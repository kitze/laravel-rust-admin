use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap};

use serde::{Deserialize, Serialize};

/// Errors produced by checked revenue/ops aggregation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OpsError {
    /// Adding active subscription amounts exceeded `i64::MAX`.
    #[error("Revenue aggregation overflowed i64::MAX for currency '{currency}'.")]
    RevenueOverflow { currency: String },
}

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
/// - Groups verified non-negative amounts by valid 3-letter ASCII ISO currency code (trimmed and
///   normalized to uppercase, sorted alphabetically for deterministic output), accumulating
///   per-category totals when present.
/// - Counts active rows missing a valid amount or 3-letter ASCII currency code as
///   `unverified_amounts`.
/// - Finds the minimum `synced_at` timestamp across active rows (`oldest_sync`).
/// - Normalizes flagged order currencies to uppercase and sorts `flagged_orders` newest-first
///   (`created_at DESC`, tie-broken by `order_id ASC`).
///
/// Note: this infallible helper uses saturating arithmetic on overflow. Prefer
/// [`try_summarize_ops_overview`] when overflow must be reported as an error.
#[must_use]
pub fn summarize_ops_overview(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
) -> AdminOpsOverview {
    let (subscriptions, revenue, unverified_amounts, oldest_sync) =
        aggregate_subscriptions(subscriptions, false).expect("saturating aggregation cannot fail");
    let flagged_orders = select_flagged_orders(flagged_orders, None);

    AdminOpsOverview {
        subscriptions,
        revenue,
        unverified_amounts,
        oldest_sync,
        flagged_orders,
    }
}

/// Fallible version of [`summarize_ops_overview`] that returns [`OpsError::RevenueOverflow`]
/// instead of silently saturating when accumulated revenue exceeds `i64::MAX`.
pub fn try_summarize_ops_overview(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
) -> Result<AdminOpsOverview, OpsError> {
    let (subscriptions, revenue, unverified_amounts, oldest_sync) =
        aggregate_subscriptions(subscriptions, true)?;
    let flagged_orders = select_flagged_orders(flagged_orders, None);

    Ok(AdminOpsOverview {
        subscriptions,
        revenue,
        unverified_amounts,
        oldest_sync,
        flagged_orders,
    })
}

/// Same as [`summarize_ops_overview`], capping `flagged_orders` to the newest `max_flagged` items
/// using bounded selection so unselected orders are never cloned or sorted.
#[must_use]
pub fn summarize_ops_overview_limited(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
    max_flagged: usize,
) -> AdminOpsOverview {
    let (subscriptions, revenue, unverified_amounts, oldest_sync) =
        aggregate_subscriptions(subscriptions, false).expect("saturating aggregation cannot fail");
    let flagged_orders = select_flagged_orders(flagged_orders, Some(max_flagged));

    AdminOpsOverview {
        subscriptions,
        revenue,
        unverified_amounts,
        oldest_sync,
        flagged_orders,
    }
}

/// Fallible version of [`summarize_ops_overview_limited`] that returns
/// [`OpsError::RevenueOverflow`] instead of saturating on `i64::MAX` overflow.
pub fn try_summarize_ops_overview_limited(
    subscriptions: &[SubscriptionMetricRow],
    flagged_orders: &[FlaggedOrderItem],
    max_flagged: usize,
) -> Result<AdminOpsOverview, OpsError> {
    let (subscriptions, revenue, unverified_amounts, oldest_sync) =
        aggregate_subscriptions(subscriptions, true)?;
    let flagged_orders = select_flagged_orders(flagged_orders, Some(max_flagged));

    Ok(AdminOpsOverview {
        subscriptions,
        revenue,
        unverified_amounts,
        oldest_sync,
        flagged_orders,
    })
}

fn is_valid_iso_currency_code(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|b| b.is_ascii_alphabetic())
}

fn aggregate_subscriptions(
    subscriptions: &[SubscriptionMetricRow],
    checked: bool,
) -> Result<(usize, Vec<CurrencyRevenue>, usize, Option<i64>), OpsError> {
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
            .filter(|c| is_valid_iso_currency_code(c))
            .map(str::to_ascii_uppercase);

        match (row.paid_amount.filter(|&amt| amt >= 0), currency) {
            (Some(amount), Some(currency)) => {
                let entry = revenue_by_currency
                    .entry(currency.clone())
                    .or_insert_with(|| CurrencyRevenue {
                        currency: currency.clone(),
                        total: 0,
                        by_category: BTreeMap::new(),
                    });
                if checked {
                    entry.total = entry.total.checked_add(amount).ok_or_else(|| {
                        OpsError::RevenueOverflow {
                            currency: currency.clone(),
                        }
                    })?;
                } else {
                    entry.total = entry.total.saturating_add(amount);
                }
                if let Some(category) = row
                    .category
                    .as_deref()
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                {
                    let bucket = entry.by_category.entry(category.to_owned()).or_insert(0);
                    if checked {
                        *bucket = bucket
                            .checked_add(amount)
                            .ok_or(OpsError::RevenueOverflow { currency })?;
                    } else {
                        *bucket = bucket.saturating_add(amount);
                    }
                }
            }
            _ => {
                unverified_amounts += 1;
            }
        }
    }

    Ok((
        active_subscriptions,
        revenue_by_currency.into_values().collect(),
        unverified_amounts,
        oldest_sync,
    ))
}

#[derive(Clone, Copy)]
struct RankedFlagged<'a> {
    index: usize,
    item: &'a FlaggedOrderItem,
}

impl RankedFlagged<'_> {
    fn cmp_output_order(&self, other: &Self) -> Ordering {
        other
            .item
            .created_at
            .cmp(&self.item.created_at)
            .then_with(|| self.item.order_id.cmp(&other.item.order_id))
            .then_with(|| self.index.cmp(&other.index))
    }
}

impl PartialEq for RankedFlagged<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_output_order(other) == Ordering::Equal
    }
}

impl Eq for RankedFlagged<'_> {}

impl PartialOrd for RankedFlagged<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Orders `RankedFlagged` so a `BinaryHeap` puts the *worst* (latest in final output) item on top
/// for O(n log k) bounded top-k selection.
impl Ord for RankedFlagged<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_output_order(other)
    }
}

fn select_flagged_orders(
    flagged_orders: &[FlaggedOrderItem],
    max_flagged: Option<usize>,
) -> Vec<FlaggedOrderItem> {
    let selected: Vec<RankedFlagged<'_>> = match max_flagged {
        Some(0) => return Vec::new(),
        Some(limit) if limit < flagged_orders.len() => {
            let mut heap: BinaryHeap<RankedFlagged<'_>> = BinaryHeap::with_capacity(limit);
            for (index, item) in flagged_orders.iter().enumerate() {
                let candidate = RankedFlagged { index, item };
                if heap.len() < limit {
                    heap.push(candidate);
                } else if let Some(worst) = heap.peek()
                    && candidate.cmp_output_order(worst) == Ordering::Less
                {
                    heap.pop();
                    heap.push(candidate);
                }
            }
            let mut items = heap.into_vec();
            items.sort_by(RankedFlagged::cmp_output_order);
            items
        }
        _ => {
            let mut items: Vec<RankedFlagged<'_>> = flagged_orders
                .iter()
                .enumerate()
                .map(|(index, item)| RankedFlagged { index, item })
                .collect();
            items.sort_by(RankedFlagged::cmp_output_order);
            items
        }
    };

    selected
        .into_iter()
        .map(|entry| {
            let mut cloned = entry.item.clone();
            cloned.currency = cloned.currency.trim().to_ascii_uppercase();
            cloned
        })
        .collect()
}
