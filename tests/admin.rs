use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use laravel::config::Env;
use laravel::http::{Json, Request, StatusCode};
use laravel::session::Session;
use laravel::testing::prelude::*;
use laravel_rust_admin::audit::{AdminAuditLogService, AuditLogQuery, NewAuditLog};
use laravel_rust_admin::bans::{
    BanCheck, BanLookup, BanRecord, BanService, BoxFuture, EnforceUserBan,
};
use laravel_rust_admin::config::{
    AdminConfig, DEFAULT_IMPERSONATION_SESSION_KEY, DEFAULT_IMPERSONATION_TTL_SECS,
};
use laravel_rust_admin::diagnostics::{DiagnosticsService, EnvRequirement, check_env_with};
use laravel_rust_admin::error::AdminError;
use laravel_rust_admin::impersonation::{
    ImpersonationManager, ImpersonationProp, ImpersonationRecord, active_impersonation,
    impersonation_prop, impersonation_prop_from_request, start_impersonation,
    start_impersonation_default, stop_impersonation,
};
use laravel_rust_admin::ops::{
    FlaggedOrderItem, SubscriptionMetricRow, summarize_ops_overview, summarize_ops_overview_limited,
};
use laravel_rust_admin::{AdminService, AdminServiceProvider};
use serde_json::{Value, json};

fn create_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("ADMIN_AUDIT_MAX_SNAPSHOT_BYTES", "2048"),
        ])
        .with_providers(|providers| {
            providers.add(AdminServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                // Impersonation endpoints exercising real Session lifecycle.
                route.post("/test/impersonation/start", |session: Session| async move {
                    let before_id = session.id();
                    let before_token = session.token();
                    let record = start_impersonation_default(&session, "admin_1", "user_42")?;
                    let after_id = session.id();
                    let after_token = session.token();
                    Ok::<_, laravel::Error>(Json(json!({
                        "beforeId": before_id,
                        "afterId": after_id,
                        "beforeToken": before_token,
                        "afterToken": after_token,
                        "record": record,
                    })))
                });

                route.post("/test/impersonation/self", |session: Session| async move {
                    start_impersonation(&session, "admin_1", "admin_1", 3600)?;
                    Ok::<_, laravel::Error>("ok")
                });

                route.post(
                    "/test/impersonation/nested",
                    |session: Session| async move {
                        start_impersonation(&session, "admin_1", "user_99", 3600)?;
                        Ok::<_, laravel::Error>("ok")
                    },
                );

                route.get("/test/impersonation/prop", |request: Request| async move {
                    Json(impersonation_prop_from_request(&request))
                });

                route.post("/test/impersonation/stop", |session: Session| async move {
                    let before_id = session.id();
                    let stopped = stop_impersonation(&session)?;
                    let after_id = session.id();
                    let prop = impersonation_prop(&session);
                    Ok::<_, laravel::Error>(Json(json!({
                        "beforeId": before_id,
                        "afterId": after_id,
                        "stopped": stopped,
                        "prop": prop,
                    })))
                });

                route.post(
                    "/test/impersonation/validate-bad-ttl",
                    |session: Session| async move {
                        start_impersonation(&session, "admin_1", "user_2", 5)?;
                        Ok::<_, laravel::Error>("ok")
                    },
                );

                route.post(
                    "/test/impersonation/validate-bad-ids",
                    |session: Session| async move {
                        assert!(matches!(
                            start_impersonation(&session, "", "user_2", 300).unwrap_err(),
                            AdminError::InvalidInput(_)
                        ));
                        assert!(matches!(
                            start_impersonation(&session, " admin_1", "user_2", 300).unwrap_err(),
                            AdminError::InvalidInput(_)
                        ));
                        assert!(matches!(
                            start_impersonation(&session, "admin_1", "user_2\n", 300).unwrap_err(),
                            AdminError::InvalidInput(_)
                        ));
                        assert!(matches!(
                            start_impersonation(&session, "admin_1", "user_2 ", 300).unwrap_err(),
                            AdminError::InvalidInput(_)
                        ));
                        Ok::<_, laravel::Error>("validated")
                    },
                );

                // Routes protected by EnforceUserBan (DB-backed, default exempt paths).
                route
                    .middleware(EnforceUserBan::database().add_exempt_path("/support/*"))
                    .group(|route| {
                        route.get("/dashboard", || async { "dashboard-ok" });
                        route.get("/api/me", || async { Json(json!({ "ok": true })) });
                        route.post("/logout", || async { "logged-out" });
                        route.get("/logout-evil", || async { "should-block" });
                        route.post("/admin/impersonation/stop", || async { "stopped" });
                        route.get("/support/help", || async { "support-ok" });
                    });

                // Redirect-mode ban enforcement routes.
                route
                    .middleware(EnforceUserBan::database().with_redirect_url("/banned"))
                    .group(|route| {
                        route.get("/portal", || async { "portal-ok" });
                        route.get("/banned", || async { "you-are-banned-page" });
                    });
            });

            // Non-web route (no Session extension) to test impersonation_prop_from_request fallback.
            routing.routes(|route| {
                route.get("/stateless/prop", |request: Request| async move {
                    Json(impersonation_prop_from_request(&request))
                });
            });
        })
        .refresh_database()
        .create()
}

fn extract_cookie_header(headers: &laravel::http::HeaderMap) -> String {
    headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|val| val.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .collect::<Vec<_>>()
        .join("; ")
}

#[laravel::test(app = create_app)]
async fn impersonation_lifecycle_guards_expiry_and_inertia_props(
    app: Application,
) -> laravel::Result<()> {
    // 1. Stateless request without Session returns inactive camelCase prop.
    let stateless = app.get("/stateless/prop").await;
    stateless.assert_ok();
    assert_eq!(
        stateless.json(),
        json!({
            "active": false,
            "originalAdminId": null,
            "targetId": null,
            "expiresAt": null
        })
    );

    // 2. Self-impersonation is rejected with 422.
    app.post("/test/impersonation/self")
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Out-of-range TTL is rejected with 422, and invalid IDs are rejected with InvalidInput.
    app.post("/test/impersonation/validate-bad-ttl")
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    app.post("/test/impersonation/validate-bad-ids")
        .await
        .assert_ok();

    // 4. Start impersonation succeeds, regenerates session ID + CSRF token, uses 7-day default TTL.
    let start_resp = app.post("/test/impersonation/start").await;
    start_resp.assert_ok();
    let start_json = start_resp.json();
    assert_ne!(start_json["beforeId"], start_json["afterId"]);
    assert_ne!(start_json["beforeToken"], start_json["afterToken"]);
    let started_at = start_json["record"]["startedAt"].as_i64().unwrap();
    let expires_at = start_json["record"]["expiresAt"].as_i64().unwrap();
    assert_eq!(expires_at - started_at, DEFAULT_IMPERSONATION_TTL_SECS);
    assert_eq!(start_json["record"]["originalAdminId"], "admin_1");
    assert_eq!(start_json["record"]["targetId"], "user_42");

    let cookie = extract_cookie_header(start_resp.headers());
    assert!(!cookie.is_empty());

    // 5. Inertia shared prop reflects active impersonation in camelCase JSON.
    let prop_resp = app
        .get("/test/impersonation/prop")
        .header("cookie", &cookie)
        .await;
    prop_resp.assert_ok();
    assert_eq!(
        prop_resp.json(),
        json!({
            "active": true,
            "originalAdminId": "admin_1",
            "targetId": "user_42",
            "expiresAt": expires_at
        })
    );

    // 6. Nested impersonation while active is rejected with 409 Conflict.
    let nested_resp = app
        .post("/test/impersonation/nested")
        .header("cookie", &cookie)
        .await;
    nested_resp.assert_status(StatusCode::CONFLICT);

    // 7. Stop impersonation clears metadata, regenerates session, and returns original_admin_id.
    let stop_resp = app
        .post("/test/impersonation/stop")
        .header("cookie", &cookie)
        .await;
    stop_resp.assert_ok();
    let stop_json = stop_resp.json();
    assert_ne!(stop_json["beforeId"], stop_json["afterId"]);
    assert_eq!(stop_json["stopped"]["originalAdminId"], "admin_1");
    assert_eq!(stop_json["stopped"]["targetId"], "user_42");
    assert_eq!(stop_json["prop"]["active"], false);

    // 8. Expired impersonation state in session is auto-cleared, does not restore admin on stop,
    //    and allows starting a brand-new impersonation session.
    let now = laravel::now().timestamp().as_second();
    let expired_record = ImpersonationRecord {
        original_admin_id: "admin_old".into(),
        target_id: "user_old".into(),
        started_at: now - 7200,
        expires_at: now - 10,
    };
    let expired_seed = json!({
        "_admin": {
            "impersonation": expired_record
        }
    });

    let expired_prop = app
        .get("/test/impersonation/prop")
        .with_session(&expired_seed)
        .await;
    expired_prop.assert_ok();
    assert_eq!(expired_prop.json()["active"], false);

    let expired_stop = app
        .post("/test/impersonation/stop")
        .with_session(&expired_seed)
        .await;
    expired_stop.assert_ok();
    assert!(expired_stop.json()["stopped"].is_null());

    // Starting a new impersonation over expired state succeeds (auto-cleared first).
    let fresh_after_expired = app
        .post("/test/impersonation/nested")
        .with_session(&expired_seed)
        .await;
    fresh_after_expired.assert_ok();

    Ok(())
}

#[laravel::test(app = create_app)]
async fn impersonation_input_validation_rejects_bad_ids_and_config(
    app: Application,
) -> laravel::Result<()> {
    // Exercise ImpersonationManager directly against a real Session obtained in a handler via HTTP.
    let mut bad_cfg = AdminConfig::default();
    bad_cfg.min_impersonation_ttl_secs = 0;
    assert!(ImpersonationManager::try_new(bad_cfg).is_err());

    let mut bad_redirect = AdminConfig::default();
    bad_redirect.ban_redirect_url = Some("https://evil.example/phish".into());
    assert!(bad_redirect.validate().is_err());
    assert!(bad_redirect.validated_ban_redirect_url().is_none());

    let mut protocol_relative = AdminConfig::default();
    protocol_relative.ban_redirect_url = Some("//evil.example".into());
    assert!(protocol_relative.validate().is_err());

    let mut good_redirect = AdminConfig::default();
    good_redirect.ban_redirect_url = Some("/banned?secret_token=abc123".into());
    assert!(good_redirect.validate().is_ok());
    let dbg = format!("{good_redirect:?}");
    assert!(
        !dbg.contains("abc123"),
        "Debug must redact query params: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"));

    // Verify all singletons resolve cleanly from AdminServiceProvider.
    let admin = app.resolve::<AdminService>().await;
    let _audit = app.resolve::<AdminAuditLogService>().await;
    let _bans = app.resolve::<BanService>().await;
    let _diag = app.resolve::<DiagnosticsService>().await;
    assert_eq!(
        admin.config().impersonation_session_key,
        DEFAULT_IMPERSONATION_SESSION_KEY
    );

    Ok(())
}

#[test]
fn ban_record_expiry_boundary_semantics() {
    let not_banned = BanRecord {
        user_id: "u1".into(),
        banned: false,
        ban_reason: None,
        ban_expires_at: None,
    };
    assert!(!not_banned.is_active(1000));
    assert!(!not_banned.is_expired(1000));
    assert!(!not_banned.is_permanent());

    let permanent = BanRecord {
        user_id: "u2".into(),
        banned: true,
        ban_reason: Some("fraud".into()),
        ban_expires_at: None,
    };
    assert!(permanent.is_permanent());
    assert!(permanent.is_active(1000));
    assert!(!permanent.is_expired(1000));

    let timed = BanRecord {
        user_id: "u3".into(),
        banned: true,
        ban_reason: Some("cooldown".into()),
        ban_expires_at: Some(2000),
    };
    assert!(!timed.is_permanent());
    assert!(timed.is_active(1999));
    assert!(!timed.is_expired(1999));
    // Boundary: ts == now_secs is expired.
    assert!(!timed.is_active(2000));
    assert!(timed.is_expired(2000));
    assert!(timed.is_expired(2001));
}

#[laravel::test(app = create_app)]
async fn ban_service_and_middleware_enforcement(app: Application) -> laravel::Result<()> {
    let bans = app.resolve::<BanService>().await;
    let now = laravel::now().timestamp().as_second();

    // 1. Guest (no session user ID) is allowed.
    app.get("/dashboard").await.assert_ok();

    // 2. Authenticated non-banned user is allowed.
    let ok_session = json!({ "_auth": { "web": { "id": "user_clean" } } });
    app.get("/dashboard")
        .with_session(&ok_session)
        .await
        .assert_ok();

    // 3. Permanent ban blocks web requests (403 text) and JSON requests (403 camelCase JSON).
    bans.ban_user("user_perm", Some("Repeated spam"), None)
        .await
        .unwrap();
    let perm_session = json!({ "_auth": { "web": { "id": "user_perm" } } });

    let web_blocked = app.get("/dashboard").with_session(&perm_session).await;
    web_blocked.assert_status(StatusCode::FORBIDDEN);
    assert!(web_blocked.text().contains("Repeated spam"));

    let json_blocked = app
        .get("/api/me")
        .header("accept", "application/json")
        .with_session(&perm_session)
        .await;
    json_blocked.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(
        json_blocked.json(),
        json!({
            "error": "account_banned",
            "reason": "Repeated spam",
            "expiresAt": null
        })
    );

    // 4. Exempt paths (/logout, /admin/impersonation/stop, /support/*) bypass ban enforcement,
    //    while prefix lookalikes (/logout-evil) remain blocked!
    app.post("/logout")
        .with_session(&perm_session)
        .await
        .assert_ok();
    app.post("/admin/impersonation/stop")
        .with_session(&perm_session)
        .await
        .assert_ok();
    app.get("/support/help")
        .with_session(&perm_session)
        .await
        .assert_ok();
    app.get("/logout-evil")
        .with_session(&perm_session)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // 5. Redirect mode redirects browser requests to /banned without looping on /banned itself,
    //    while JSON requests still receive 403 JSON.
    let portal_redirect = app.get("/portal").with_session(&perm_session).await;
    portal_redirect.assert_redirect_to("/banned");
    app.get("/banned")
        .with_session(&perm_session)
        .await
        .assert_ok();
    app.get("/portal")
        .header("accept", "application/json")
        .with_session(&perm_session)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // 6. Active timed ban blocks and exposes expiresAt in JSON.
    let future_ts = now + 3600;
    bans.ban_user("user_timed", Some("7d cooldown"), Some(future_ts))
        .await
        .unwrap();
    let timed_session = json!({ "_auth": { "web": { "id": "user_timed" } } });
    let timed_resp = app
        .get("/api/me")
        .header("accept", "application/json")
        .with_session(&timed_session)
        .await;
    timed_resp.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(
        timed_resp.json(),
        json!({
            "error": "account_banned",
            "reason": "7d cooldown",
            "expiresAt": future_ts
        })
    );

    // 7. Expired timed ban is auto-cleared in the DB AND the request is allowed!
    let past_ts = now - 60;
    bans.ban_user("user_expired", Some("old ban"), Some(past_ts))
        .await
        .unwrap();
    let expired_session = json!({ "_auth": { "web": { "id": "user_expired" } } });
    app.get("/dashboard")
        .with_session(&expired_session)
        .await
        .assert_ok();

    let after_clear = bans.get_ban("user_expired").await.unwrap().unwrap();
    assert!(!after_clear.banned);
    assert_eq!(after_clear.ban_reason, None);
    assert_eq!(after_clear.ban_expires_at, None);
    assert_eq!(
        bans.check_ban("user_expired").await.unwrap(),
        BanCheck::Allowed
    );

    // Direct check_ban returns ExpiredCleared on the transition.
    bans.ban_user("user_exp_direct", Some("stale"), Some(past_ts))
        .await
        .unwrap();
    assert_eq!(
        bans.check_ban("user_exp_direct").await.unwrap(),
        BanCheck::ExpiredCleared
    );

    // 8. Unban restores access immediately.
    bans.unban_user("user_perm").await.unwrap();
    app.get("/dashboard")
        .with_session(&perm_session)
        .await
        .assert_ok();

    // 9. Validation errors on bad inputs.
    assert!(matches!(
        bans.ban_user("", None, None).await.unwrap_err(),
        AdminError::InvalidInput(_)
    ));
    assert!(matches!(
        bans.ban_user("user_bad", None, Some(0)).await.unwrap_err(),
        AdminError::InvalidInput(_)
    ));
    assert!(matches!(
        bans.ban_user_for("user_bad", None, 0).await.unwrap_err(),
        AdminError::InvalidInput(_)
    ));

    Ok(())
}

#[derive(Clone, Default)]
struct InMemoryUsersTableBans {
    rows: Arc<Mutex<HashMap<String, BanRecord>>>,
}

impl BanLookup for InMemoryUsersTableBans {
    fn get_ban<'a>(
        &'a self,
        user_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<BanRecord>, AdminError>> {
        let record = self.rows.lock().unwrap().get(user_id).cloned();
        Box::pin(async move { Ok(record) })
    }

    fn clear_ban<'a>(&'a self, user_id: &'a str) -> BoxFuture<'a, Result<(), AdminError>> {
        if let Some(entry) = self.rows.lock().unwrap().get_mut(user_id) {
            entry.banned = false;
            entry.ban_reason = None;
            entry.ban_expires_at = None;
        }
        Box::pin(async move { Ok(()) })
    }
}

#[laravel::test]
async fn custom_ban_lookup_and_sync_resolver_work_in_middleware() -> laravel::Result<()> {
    let store = InMemoryUsersTableBans::default();
    let now = laravel::time::Timestamp::now().as_second();
    store.rows.lock().unwrap().insert(
        "42".into(),
        BanRecord {
            user_id: "42".into(),
            banned: true,
            ban_reason: Some("Custom table ban".into()),
            ban_expires_at: None,
        },
    );
    store.rows.lock().unwrap().insert(
        "99".into(),
        BanRecord {
            user_id: "99".into(),
            banned: true,
            ban_reason: Some("Expired custom ban".into()),
            ban_expires_at: Some(now - 5),
        },
    );

    let store_for_app = store.clone();
    let store_for_async = store.clone();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let sync_mw = EnforceUserBan::new(store_for_app)
                .with_sync_resolver(|req| req.header("x-user-id").map(ToOwned::to_owned));
            let async_mw = EnforceUserBan::new(store_for_async)
                .with_async_resolver(|req| {
                    let id = req.header("x-async-user").map(ToOwned::to_owned);
                    Box::pin(async move { Ok(id) })
                })
                // External redirect URLs must be ignored (no open redirect; fall back to 403).
                .with_redirect_url("https://evil.example/phish");

            routing.routes(move |route| {
                route.middleware(sync_mw).group(|route| {
                    route.get("/custom", || async { "custom-ok" });
                });
                route.middleware(async_mw).group(|route| {
                    route.get("/async-custom", || async { "async-ok" });
                });
            });
        })
        .create();

    // User 42 is banned in the custom lookup.
    let blocked = app
        .get("/custom")
        .header("x-user-id", "42")
        .header("accept", "application/json")
        .await;
    blocked.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(blocked.json()["reason"], "Custom table ban");

    // Async resolver blocks user 42 with 403 (invalid external redirect URL ignored).
    let async_blocked = app.get("/async-custom").header("x-async-user", "42").await;
    async_blocked.assert_status(StatusCode::FORBIDDEN);
    assert!(async_blocked.text().contains("Custom table ban"));

    // User 99's expired ban is auto-cleared via BanLookup::clear_ban and request succeeds.
    app.get("/custom")
        .header("x-user-id", "99")
        .await
        .assert_ok();
    assert!(!store.rows.lock().unwrap().get("99").unwrap().banned);

    Ok(())
}

#[laravel::test(app = create_app)]
async fn numeric_session_user_id_ban_for_and_admin_service_facade(
    app: Application,
) -> laravel::Result<()> {
    let admin = app.resolve::<AdminService>().await;

    // Numeric user ID in session (`_auth.web.id = 777`) works with ban_user_for.
    let timed = admin
        .bans()
        .ban_user_for("777", Some("Rate abuse"), 600)
        .await
        .unwrap();
    assert!(timed.ban_expires_at.is_some());

    let numeric_session = json!({ "_auth": { "web": { "id": 777 } } });
    let blocked = app
        .get("/api/me")
        .header("accept", "application/json")
        .with_session(&numeric_session)
        .await;
    blocked.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(blocked.json()["reason"], "Rate abuse");

    // Unban via AdminService facade restores access.
    admin.unban_user("777").await.unwrap();
    assert_eq!(admin.check_ban("777").await.unwrap(), BanCheck::Allowed);
    app.get("/api/me")
        .with_session(&numeric_session)
        .await
        .assert_ok();

    // Audit & diagnostics via AdminService facade.
    let entry = admin
        .record_audit(
            NewAuditLog::new("admin_9", "user.unban", "user", "777")
                .with_snapshot(json!({ "restored": true })),
        )
        .await
        .unwrap();
    let listed = admin
        .list_audit(AuditLogQuery::new().actor_id("admin_9"))
        .await
        .unwrap();
    assert_eq!(listed, vec![entry]);

    let diag = admin
        .runtime_diagnostics(
            "0.2.0",
            &[
                EnvRequirement::optional("PATH", "system"),
                EnvRequirement::required("LARAVEL_RUST_ADMIN_DEFINITELY_UNSET_9999", "custom"),
            ],
        )
        .await;
    assert!(diag.db_ok);
    assert_eq!(diag.missing_required_env_count, 1);
    assert!(diag.env_checklist[0].present);
    assert!(!diag.env_checklist[1].present);

    // Ensure process env value (PATH) is never leaked into JSON or Debug output.
    if let Ok(path_val) = std::env::var("PATH")
        && !path_val.is_empty()
    {
        let json_out = serde_json::to_string(&diag).unwrap();
        let dbg_out = format!("{diag:?}");
        assert!(!json_out.contains(&path_val));
        assert!(!dbg_out.contains(&path_val));
    }

    Ok(())
}

#[laravel::test(app = create_app)]
async fn immutable_audit_log_append_filter_pagination_and_validation(
    app: Application,
) -> laravel::Result<()> {
    let audit = app.resolve::<AdminAuditLogService>().await;

    let e1 = audit
        .record(
            NewAuditLog::new("admin_1", "user.ban", "user", "u_100")
                .with_reason("Spamming")
                .with_snapshot(json!({ "banned": true, "previousRole": "user" })),
        )
        .await
        .unwrap();
    let e2 = audit
        .record(
            NewAuditLog::new("admin_2", "sponsor.approve", "sponsorship", "sp_1")
                .with_snapshot(json!({ "status": "approved" })),
        )
        .await
        .unwrap();
    let e3 = audit
        .record(
            NewAuditLog::new("admin_1", "user.unban", "user", "u_100")
                .with_reason("Appeal accepted")
                .with_snapshot(json!({ "banned": false })),
        )
        .await
        .unwrap();

    assert!(e1.id > 0);
    assert!(e2.id > e1.id);
    assert!(e3.id > e2.id);

    // find(id) retrieves exact entry and returns None for missing/non-positive IDs.
    let found = audit.find(e1.id).await.unwrap().expect("e1 found");
    assert_eq!(found, e1);
    assert_eq!(found.reason.as_deref(), Some("Spamming"));
    assert!(audit.find(0).await.unwrap().is_none());
    assert!(audit.find(999_999).await.unwrap().is_none());

    // Default list returns newest first (e3, e2, e1).
    let all = audit.list(AuditLogQuery::new()).await.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, e3.id);
    assert_eq!(all[1].id, e2.id);
    assert_eq!(all[2].id, e1.id);

    // Pagination (limit + offset).
    let page = audit
        .list(AuditLogQuery::new().limit(1).offset(1))
        .await
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, e2.id);

    // Filtering by actor, action, target_type, target_id.
    let by_actor = audit
        .list(AuditLogQuery::new().actor_id("admin_1"))
        .await
        .unwrap();
    assert_eq!(by_actor.len(), 2);
    assert_eq!(by_actor[0].id, e3.id);
    assert_eq!(by_actor[1].id, e1.id);

    let by_target_and_action = audit
        .list(
            AuditLogQuery::new()
                .target_type("user")
                .target_id("u_100")
                .action("user.ban"),
        )
        .await
        .unwrap();
    assert_eq!(by_target_and_action.len(), 1);
    assert_eq!(by_target_and_action[0].id, e1.id);

    // camelCase JSON serialization check.
    let serialized = serde_json::to_value(&e1).unwrap();
    assert_eq!(serialized["actorId"], "admin_1");
    assert_eq!(serialized["targetType"], "user");
    assert_eq!(serialized["targetId"], "u_100");
    assert!(serialized["createdAt"].is_i64());

    // Validation: non-object snapshot rejected.
    assert!(matches!(
        audit
            .record(
                NewAuditLog::new("admin_1", "bad.snap", "user", "u_1")
                    .with_snapshot(json!(["not", "an", "object"])),
            )
            .await
            .unwrap_err(),
        AdminError::InvalidInput(_)
    ));

    // Validation: oversized snapshot rejected (configured max is 2048 bytes in create_app).
    let huge = "x".repeat(4096);
    assert!(matches!(
        audit
            .record(
                NewAuditLog::new("admin_1", "huge.snap", "user", "u_1")
                    .with_snapshot(json!({ "blob": huge })),
            )
            .await
            .unwrap_err(),
        AdminError::InvalidInput(_)
    ));

    // Validation: empty/whitespace/control IDs and limit=0 rejected.
    assert!(matches!(
        audit
            .record(NewAuditLog::new(" admin_1", "user.ban", "user", "u_1"))
            .await
            .unwrap_err(),
        AdminError::InvalidInput(_)
    ));
    assert!(matches!(
        audit
            .record(NewAuditLog::new("admin_1", "user.ban\n", "user", "u_1"))
            .await
            .unwrap_err(),
        AdminError::InvalidInput(_)
    ));
    assert!(matches!(
        audit.list(AuditLogQuery::new().limit(0)).await.unwrap_err(),
        AdminError::InvalidInput(_)
    ));

    Ok(())
}

#[laravel::test(app = create_app)]
async fn diagnostics_pings_db_and_never_leaks_env_values(app: Application) -> laravel::Result<()> {
    let diagnostics = app.resolve::<DiagnosticsService>().await;

    let secret_value = "sk_live_SUPER_SECRET_TOKEN_987654321";
    let env = Env::from_iter([
        ("STRIPE_SECRET_KEY", secret_value),
        ("EMPTY_VAR", ""),
        ("WHITESPACE_VAR", "   \t  "),
        ("OPTIONAL_PRESENT", "yes"),
    ]);

    let requirements = vec![
        EnvRequirement::required("STRIPE_SECRET_KEY", "billing"),
        EnvRequirement::required("EMPTY_VAR", "billing"),
        EnvRequirement::required("WHITESPACE_VAR", "auth"),
        EnvRequirement::required("MISSING_REQUIRED_KEY", "database"),
        EnvRequirement::optional("OPTIONAL_PRESENT", "analytics"),
        EnvRequirement::optional("OPTIONAL_MISSING", "analytics"),
    ];

    let checklist = check_env_with(&env, &requirements);
    assert_eq!(checklist.len(), 6);
    assert!(checklist[0].present);
    assert!(!checklist[1].present);
    assert!(!checklist[2].present);
    assert!(!checklist[3].present);
    assert!(checklist[4].present);
    assert!(!checklist[5].present);

    let report = diagnostics
        .runtime_diagnostics_with_env("1.2.3", &requirements, &env)
        .await;

    assert!(report.db_ok);
    assert_eq!(report.app_version, "1.2.3");
    assert_eq!(report.app_env, "testing");
    assert_eq!(report.missing_required_env_count, 3);
    assert!(!report.is_healthy());

    // Ensure raw env values NEVER appear in serialized JSON or Debug output!
    let json_text = serde_json::to_string(&report).unwrap();
    let debug_text = format!("{report:?}");
    assert!(!json_text.contains(secret_value));
    assert!(!debug_text.contains(secret_value));

    let json_val: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json_val["appVersion"], "1.2.3");
    assert_eq!(json_val["appEnv"], "testing");
    assert_eq!(json_val["dbOk"], true);
    assert!(json_val["latencyMs"].is_u64());
    assert!(json_val["uptimeSecs"].is_u64());
    assert_eq!(json_val["missingRequiredEnvCount"], 3);
    assert_eq!(json_val["envChecklist"].as_array().unwrap().len(), 6);
    assert_eq!(
        json_val["envChecklist"][0],
        json!({
            "key": "STRIPE_SECRET_KEY",
            "present": true,
            "required": true,
            "category": "billing"
        })
    );

    // When all required vars are present and DB ping passes, report is healthy.
    let healthy_report = diagnostics
        .runtime_diagnostics_with_env(
            "1.2.3",
            &[EnvRequirement::required("STRIPE_SECRET_KEY", "billing")],
            &env,
        )
        .await;
    assert!(healthy_report.is_healthy());

    Ok(())
}

#[test]
fn ops_overview_aggregates_currencies_unverified_oldest_sync_and_flagged_orders() {
    let subscriptions = vec![
        SubscriptionMetricRow::new(Some(2900), Some("usd"), Some(1_700_000_500))
            .with_category("api"),
        SubscriptionMetricRow::new(Some(4900), Some(" USD "), Some(1_700_000_100))
            .with_category("pro"),
        SubscriptionMetricRow::new(Some(1500), Some("eur"), Some(1_700_000_300))
            .with_category("api"),
        SubscriptionMetricRow::new(Some(0), Some("usd"), Some(1_700_000_400)).with_category("api"),
        // Unverified: missing amount
        SubscriptionMetricRow::new(None, Some("usd"), Some(1_700_000_200)),
        // Unverified: blank currency
        SubscriptionMetricRow::new(Some(1000), Some("   "), Some(1_700_000_250)),
        // Unverified: negative amount
        SubscriptionMetricRow::new(Some(-500), Some("usd"), None),
        // Inactive row MUST be excluded from count, revenue, unverified, and oldest_sync!
        SubscriptionMetricRow::new(Some(99_999), Some("gbp"), Some(1_600_000_000))
            .with_active(false),
    ];

    let flagged = vec![
        FlaggedOrderItem {
            order_id: "ord_old".into(),
            product_id: "prod_topup".into(),
            user_id: Some("u_1".into()),
            amount: 1000,
            currency: "usd".into(),
            flag_reason: Some("non_pro_topup".into()),
            created_at: 100,
        },
        FlaggedOrderItem {
            order_id: "ord_newest".into(),
            product_id: "prod_topup".into(),
            user_id: None,
            amount: 5000,
            currency: " eur ".into(),
            flag_reason: None,
            created_at: 300,
        },
        FlaggedOrderItem {
            order_id: "ord_mid_b".into(),
            product_id: "prod_topup".into(),
            user_id: Some("u_2".into()),
            amount: 2000,
            currency: "USD".into(),
            flag_reason: Some("velocity".into()),
            created_at: 200,
        },
        FlaggedOrderItem {
            order_id: "ord_mid_a".into(),
            product_id: "prod_topup".into(),
            user_id: Some("u_3".into()),
            amount: 2000,
            currency: "usd".into(),
            flag_reason: Some("velocity".into()),
            created_at: 200,
        },
    ];

    let summary = summarize_ops_overview(&subscriptions, &flagged);
    assert_eq!(summary.subscriptions, 7);
    assert_eq!(summary.unverified_amounts, 3);
    assert_eq!(summary.oldest_sync, Some(1_700_000_100));

    // Currencies sorted deterministically: EUR, USD.
    assert_eq!(summary.revenue.len(), 2);
    assert_eq!(summary.revenue[0].currency, "EUR");
    assert_eq!(summary.revenue[0].total, 1500);
    assert_eq!(summary.revenue[0].by_category.get("api"), Some(&1500));

    assert_eq!(summary.revenue[1].currency, "USD");
    assert_eq!(summary.revenue[1].total, 7800);
    assert_eq!(summary.revenue[1].by_category.get("api"), Some(&2900));
    assert_eq!(summary.revenue[1].by_category.get("pro"), Some(&4900));

    // Flagged orders sorted newest-first, tie-broken by order_id ascending, currency uppercased.
    let ids: Vec<&str> = summary
        .flagged_orders
        .iter()
        .map(|f| f.order_id.as_str())
        .collect();
    assert_eq!(ids, vec!["ord_newest", "ord_mid_a", "ord_mid_b", "ord_old"]);
    assert_eq!(summary.flagged_orders[0].currency, "EUR");
    assert_eq!(summary.flagged_orders[3].currency, "USD");

    // Limited variant caps flagged_orders to newest N.
    let limited = summarize_ops_overview_limited(&subscriptions, &flagged, 2);
    assert_eq!(limited.flagged_orders.len(), 2);
    assert_eq!(limited.flagged_orders[0].order_id, "ord_newest");
    assert_eq!(limited.flagged_orders[1].order_id, "ord_mid_a");

    // camelCase JSON check.
    let json_val = serde_json::to_value(&summary).unwrap();
    assert_eq!(json_val["subscriptions"], 7);
    assert_eq!(json_val["unverifiedAmounts"], 3);
    assert_eq!(json_val["oldestSync"], 1_700_000_100);
    assert!(json_val["flaggedOrders"].is_array());
}

#[test]
fn impersonation_prop_inactive_and_active_serialization() {
    let inactive = ImpersonationProp::inactive();
    assert_eq!(
        serde_json::to_value(&inactive).unwrap(),
        json!({
            "active": false,
            "originalAdminId": null,
            "targetId": null,
            "expiresAt": null
        })
    );

    let active = ImpersonationProp::from(ImpersonationRecord {
        original_admin_id: "adm_1".into(),
        target_id: "usr_2".into(),
        started_at: 1000,
        expires_at: 2000,
    });
    assert_eq!(
        serde_json::to_value(&active).unwrap(),
        json!({
            "active": true,
            "originalAdminId": "adm_1",
            "targetId": "usr_2",
            "expiresAt": 2000
        })
    );

    // Ensure `active_impersonation` is re-exported cleanly at module and crate root.
    let _fn_ptr: fn(&Session) -> Option<ImpersonationRecord> = active_impersonation;
}

fn create_app_with_invalid_config() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("ADMIN_SESSION_USER_ID_KEY", "_auth.web.id "),
        ])
        .with_providers(|providers| {
            providers.add(AdminServiceProvider);
        })
        .refresh_database()
        .create()
}

#[laravel::test(app = create_app_with_invalid_config)]
async fn invalid_admin_config_fails_closed_on_service_resolution(
    _app: Application,
) -> laravel::Result<()> {
    assert!(
        laravel::container::resolve::<AdminService>().await.is_err(),
        "invalid ADMIN_SESSION_USER_ID_KEY must fail closed instead of silently disabling ban enforcement"
    );
    assert!(
        laravel::container::resolve::<AdminAuditLogService>()
            .await
            .is_err()
    );
    Ok(())
}

#[laravel::test(app = create_app)]
async fn rejects_deeply_nested_audit_snapshot_and_exempts_fragment_redirect_urls(
    app: Application,
) -> laravel::Result<()> {
    let audit = app.resolve::<AdminAuditLogService>().await;

    // 130-level nested object is < 1 KiB but exceeds serde_json's default 128 recursion limit.
    let mut deep = Value::Null;
    for _ in 0..130 {
        let mut map = serde_json::Map::new();
        map.insert("x".into(), deep);
        deep = Value::Object(map);
    }
    let err = audit
        .record(NewAuditLog::new("admin_1", "deep.test", "user", "u1").with_snapshot(deep))
        .await
        .expect_err("deeply nested snapshot must be rejected on write");
    assert!(matches!(err, AdminError::InvalidInput(_)));
    // Subsequent list() remains healthy.
    assert!(audit.list(AuditLogQuery::new()).await?.is_empty());

    // Redirect URL containing a `#fragment` must still exempt the base `/banned` path (no loop).
    let store = InMemoryUsersTableBans::default();
    store.rows.lock().unwrap().insert(
        "banned_frag".into(),
        BanRecord {
            user_id: "banned_frag".into(),
            banned: true,
            ban_reason: Some("frag test".into()),
            ban_expires_at: None,
        },
    );
    let mw = EnforceUserBan::new(store)
        .with_session_user_id_key("invalid key with spaces")
        .with_redirect_url("/banned#support");
    let frag_app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_routing(move |routing, _| {
            let mw = mw.clone();
            routing.web(move |route| {
                route.middleware(mw).group(|route| {
                    route.get("/dashboard", || async { "ok" });
                    route.get("/banned", || async { "banned page" });
                });
            });
        })
        .create();

    let session = json!({ "_auth": { "web": { "id": "banned_frag" } } });
    // Invalid session key was ignored (retained valid `_auth.web.id` default), so /dashboard redirects.
    frag_app
        .get("/dashboard")
        .with_session(&session)
        .await
        .assert_redirect_to("/banned#support");
    // /banned is exempted despite the `#support` fragment in ban_redirect_url.
    frag_app
        .get("/banned")
        .with_session(&session)
        .await
        .assert_ok()
        .assert_see("banned page");

    Ok(())
}

#[test]
fn ops_overview_checked_overflow_malformed_currencies_and_bounded_selection() {
    use laravel_rust_admin::{
        OpsError, try_summarize_ops_overview, try_summarize_ops_overview_limited,
    };

    // Exact i64::MAX succeeds; +1 overflows with OpsError::RevenueOverflow.
    let exact_max = vec![SubscriptionMetricRow::new(Some(i64::MAX), Some("usd"), None)];
    let ok = try_summarize_ops_overview(&exact_max, &[]).unwrap();
    assert_eq!(ok.revenue[0].total, i64::MAX);

    let overflow_total = vec![
        SubscriptionMetricRow::new(Some(i64::MAX), Some("usd"), None).with_category("a"),
        SubscriptionMetricRow::new(Some(1), Some("usd"), None).with_category("b"),
    ];
    assert_eq!(
        try_summarize_ops_overview(&overflow_total, &[]).unwrap_err(),
        OpsError::RevenueOverflow {
            currency: "USD".into(),
        }
    );

    // Malformed currency codes count as unverified, while trimmed 3-letter ASCII codes succeed.
    let malformed = vec![
        SubscriptionMetricRow::new(Some(100), Some("N/A"), None),
        SubscriptionMetricRow::new(Some(100), Some("US$"), None),
        SubscriptionMetricRow::new(Some(100), Some("123"), None),
        SubscriptionMetricRow::new(Some(100), Some("dollars"), None),
        SubscriptionMetricRow::new(Some(250), Some(" usd "), None),
    ];
    let overview = try_summarize_ops_overview(&malformed, &[]).unwrap();
    assert_eq!(overview.subscriptions, 5);
    assert_eq!(overview.unverified_amounts, 4);
    assert_eq!(overview.revenue.len(), 1);
    assert_eq!(overview.revenue[0].currency, "USD");
    assert_eq!(overview.revenue[0].total, 250);

    // Limited flagged selection matches unlimited prefix for 0, 1, 2, n, n+1 (including ties).
    let flagged: Vec<FlaggedOrderItem> = [
        ("ord_c", 200, "usd"),
        ("ord_a", 200, " eur "),
        ("ord_b", 200, "gbp"),
        ("ord_new", 500, "usd"),
        ("ord_old", 100, "cad"),
    ]
    .into_iter()
    .map(|(id, ts, cur)| FlaggedOrderItem {
        order_id: id.into(),
        product_id: "p".into(),
        user_id: None,
        amount: 100,
        currency: cur.into(),
        flag_reason: None,
        created_at: ts,
    })
    .collect();

    let full = summarize_ops_overview(&[], &flagged);
    for limit in [0, 1, 2, 3, flagged.len(), flagged.len() + 1] {
        let limited = summarize_ops_overview_limited(&[], &flagged, limit);
        let checked = try_summarize_ops_overview_limited(&[], &flagged, limit).unwrap();
        let expected_len = limit.min(full.flagged_orders.len());
        assert_eq!(limited.flagged_orders, full.flagged_orders[..expected_len]);
        assert_eq!(checked.flagged_orders, full.flagged_orders[..expected_len]);
    }
}

#[test]
fn diagnostics_env_checklist_returns_trimmed_canonical_key() {
    let env = Env::from_iter([("DATABASE_URL", "sqlite::memory:")]);
    let checklist = check_env_with(
        &env,
        &[
            EnvRequirement::required(" DATABASE_URL ", "database"),
            EnvRequirement::required("   ", "database"),
        ],
    );
    assert_eq!(checklist[0].key, "DATABASE_URL");
    assert!(checklist[0].present);
    assert_eq!(checklist[1].key, "");
    assert!(!checklist[1].present);

    let diag = DiagnosticsService::new("testing")
        .with_ping_timeout(std::time::Duration::from_millis(500));
    assert_eq!(diag.ping_timeout(), std::time::Duration::from_millis(500));
}

#[test]
fn audit_config_rejects_excessive_combined_page_byte_budget() {
    use laravel_rust_admin::{
        ABSOLUTE_MAX_AUDIT_PAGE_SIZE, AdminConfig, MAX_AUDIT_MAX_SNAPSHOT_BYTES,
        MAX_AUDIT_PAGE_BYTES,
    };

    let mut cfg = AdminConfig::default();
    assert!(cfg.validate().is_ok());

    // 1 MiB * 1000 = 1000 MiB > 32 MiB budget -> rejected.
    cfg.audit_max_snapshot_bytes = MAX_AUDIT_MAX_SNAPSHOT_BYTES;
    cfg.audit_max_page_size = ABSOLUTE_MAX_AUDIT_PAGE_SIZE;
    assert!(cfg.validate().is_err());

    // Exact boundary (1 MiB * 32 = 32 MiB) -> accepted.
    cfg.audit_max_page_size = (MAX_AUDIT_PAGE_BYTES / MAX_AUDIT_MAX_SNAPSHOT_BYTES) as u64;
    cfg.audit_default_page_size = cfg.audit_max_page_size;
    assert!(cfg.validate().is_ok());
}

#[laravel::test(app = create_app)]
async fn audit_log_uses_chronological_index_and_cursor_pagination_avoids_duplicates(
    app: Application,
) -> laravel::Result<()> {
    let audit = app.resolve::<AdminAuditLogService>().await;

    #[derive(laravel::db::FromRow)]
    struct ExplainRow {
        detail: String,
    }

    // Verify SQLite uses the (created_at, id) index without temp B-tree sorting.
    let plan: Vec<String> = laravel::db::query!(
        "EXPLAIN QUERY PLAN SELECT id, actor_id, action, target_type, target_id, reason, snapshot_json, created_at FROM admin_audit_logs ORDER BY created_at DESC, id DESC LIMIT 10"
    )
    .select_as::<ExplainRow>()
    .await?
    .into_iter()
    .map(|row| row.detail)
    .collect();
    let plan_text = plan.join(" | ");
    assert!(
        plan_text.contains("admin_audit_logs_created_id_idx"),
        "expected query plan to use admin_audit_logs_created_id_idx, got: {plan_text}"
    );
    assert!(
        !plan_text.contains("USE TEMP B-TREE"),
        "expected no temp B-tree sort, got: {plan_text}"
    );

    // Insert 3 records (likely sharing the same second timestamp), paginate page 1,
    // append a 4th record mid-pagination, and verify keyset cursor returns remaining
    // original records with zero duplicates.
    let e1 = audit
        .record(NewAuditLog::new("admin_1", "a.1", "user", "u1"))
        .await
        .unwrap();
    let e2 = audit
        .record(NewAuditLog::new("admin_1", "a.2", "user", "u2"))
        .await
        .unwrap();
    let e3 = audit
        .record(NewAuditLog::new("admin_1", "a.3", "user", "u3"))
        .await
        .unwrap();

    let page1 = audit.list(AuditLogQuery::new().limit(2)).await.unwrap();
    assert_eq!(
        page1.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e3.id, e2.id]
    );

    // Concurrent append before page 2.
    let _e4 = audit
        .record(NewAuditLog::new("admin_1", "a.4", "user", "u4"))
        .await
        .unwrap();

    let page2 = audit
        .list(AuditLogQuery::new().limit(2).before_entry(&page1[1]))
        .await
        .unwrap();
    assert_eq!(page2.iter().map(|e| e.id).collect::<Vec<_>>(), vec![e1.id]);

    Ok(())
}
