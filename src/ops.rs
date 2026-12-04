use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

const fn default_active() -> bool {
    true
}

/// Input row representing a subscription for revenue & sync aggregation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionMetricRow {
    /// Optional product/category bucket (e.g. `"api"`, `"pro"`, `"sponsorship"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Paid amount in minor units (e.g. cents). `None` or negative values count as unverified.
    pub paid_amount: Option<i64>,
    /// ISO currency code (normalized to uppercase). `None` or blank counts as unverified.
    pub paid_currency: Option<String>,
    /// Last successful billing sync timestamp in unix seconds.
    pub synced_at: Option<i64>,
    /// Whether this subscription is currently active and paid (defaults to `true`).
    #[serde(default = "default_active")]
    pub active: bool,
}

impl SubscriptionMetricRow {
    /// Creates an active subscription metric row.
    #[must_use]
    pub fn new(
        paid_amount: Option<i64>,
        paid_currency: Option<impl Into<String>>,
        synced_at: Option<i64>,
    ) -> Self {
        Self {
            category: None,
            paid_amount,
            paid_currency: paid_currency.map(Into::into),
            synced_at,
            active: true,
        }
    }

    /// Attaches a product/category bucket (e.g. `"api"`).
    #[must_use]
    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = Some(category.into());
        self
    }

    /// Sets whether this subscription row is active.
    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }
}

/// A flagged order or top-up requiring manual admin review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlaggedOrderItem {
    pub order_id: String,
    pub product_id: String,
    pub user_id: Option<String>,
    pub amount: i64,
    pub currency: String,
    pub flag_reason: Option<String>,
    pub created_at: i64,
}

/// Aggregated revenue for a single uppercase currency code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrencyRevenue {
    pub currency: String,
    pub total: i64,
    /// Optional breakdown by `SubscriptionMetricRow::category`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_category: BTreeMap<String, i64>,
}

/// Aggregated admin revenue & operations overview.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminOpsOverview {
    pub subscriptions: usize,
    pub revenue: Vec<CurrencyRevenue>,
    pub unverified_amounts: usize,
    pub oldest_sync: Option<i64>,
    pub flagged_orders: Vec<FlaggedOrderItem>,
}

/// Pure aggregation producing an [`AdminOpsOverview`] from subscription rows and flagged orders.
///
/// - Counts only active (`row.active == true`) subscription rows.
/// - Groups verified non-negative amounts by trimmed uppercase currency code (sorted
///   alphabetically for deterministic output), accumulating per-category totals when present.
/// - Counts active rows missing a valid amount or currency as `unverified_amounts`.
/// - Finds the minimum `synced_at` timestamp across active rows (`oldest_sync`).
/// - Normalizes flagged order currencies to uppercase and sorts `flagged_orders` newest-first
///   (`created_at DESC`, tie-broken by `order_id ASC`).
#[must_use]
pub fn summarize_ops_overview(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
) -> AdminOpsOverview {
    let mut active_subscriptions = 0usize;
    let mut unverified_amounts = 0usize;
    let mut oldest_sync: Option<i64> = None;
    let mut revenue_by_currency: BTreeMap<String, CurrencyRevenue> = BTreeMap::new();

    for row in subscriptions {
        if !row.active {
            continue;
        }
        active_subscriptions += 1;

        if let Some(ts) = row.synced_at {
            oldest_sync = Some(oldest_sync.map_or(ts, |existing| existing.min(ts)));
        }

        let currency = row
            .paid_currency
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_ascii_uppercase);

        match (row.paid_amount.filter(|&amt| amt >= 0), currency) {
            (Some(amount), Some(currency)) => {
                let entry = revenue_by_currency
                    .entry(currency.clone())
                    .or_insert_with(|| CurrencyRevenue {
                        currency,
                        total: 0,
                        by_category: BTreeMap::new(),
                    });
                entry.total = entry.total.saturating_add(amount);
                if let Some(category) = row
                    .category
                    .as_deref()
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                {
                    let bucket = entry.by_category.entry(category.to_owned()).or_insert(0);
                    *bucket = bucket.saturating_add(amount);
                }
            }
            _ => {
                unverified_amounts += 1;
            }
        }
    }

    let mut sorted_flagged: Vec<FlaggedOrderItem> = flagged_orders
        .iter()
        .cloned()
        .map(|mut item| {
            item.currency = item.currency.trim().to_ascii_uppercase();
            item
        })
        .collect();
    sorted_flagged.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.order_id.cmp(&b.order_id))
    });

    AdminOpsOverview {
        subscriptions: active_subscriptions,
        revenue: revenue_by_currency.into_values().collect(),
        unverified_amounts,
        oldest_sync,
        flagged_orders: sorted_flagged,
    }
}

/// Same as [`summarize_ops_overview`], capping `flagged_orders` to the newest `max_flagged` items.
#[must_use]
pub fn summarize_ops_overview_limited(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
    max_flagged: usize,
) -> AdminOpsOverview {
    let mut overview = summarize_ops_overview(subscriptions, flagged_orders);
    overview.flagged_orders.truncate(max_flagged);
    overview
}
