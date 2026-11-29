"""Subscription plan templates. The Super Admin can override limits per company."""
PLANS: dict[str, dict[str, int]] = {
    "trial": {"max_assets": 5, "max_scans_per_month": 10, "max_users": 5},
    "standard": {"max_assets": 50, "max_scans_per_month": 100, "max_users": 25},
    "enterprise": {"max_assets": 1000, "max_scans_per_month": 5000, "max_users": 500},
}
