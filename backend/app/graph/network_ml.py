"""Synthetic Financial Network Generator & Experimental Community-Isolated Graph ML Evaluation."""

import math
import time
from typing import Any

import networkx as nx
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

NETWORK_PROFILES: dict[str, tuple[int, int, int]] = {
    # (accounts, transactions, community_clusters)
    "micro": (120, 1_000, 12),
    "small": (1_500, 10_000, 60),
    "standard": (10_000, 100_000, 250),
}

TXN_ONLY_FEATURES = [
    "avg_txn_amount_log",
    "max_txn_amount_log",
    "txn_velocity_24h",
    "new_beneficiary_ratio",
    "device_unrecognized_ratio",
    "auth_anomaly_rate",
]

GRAPH_ONLY_FEATURES = [
    "in_degree",
    "out_degree",
    "weighted_degree_log",
    "counterparty_diversity",
    "pagerank",
    "community_size",
    "community_density",
    "shared_device_count",
    "pass_through_ratio",
    "cycle_participation",
    "relationship_age_days",
    "connected_alert_count",
    "neighbor_alert_avg",
    "flow_symmetry",
    "two_hop_pass_through",
]


def generate_synthetic_financial_network(
    *,
    profile: str = "small",
    seed: int = 20261226,
    suspicious_community_rate: float = 0.12,
) -> tuple[pd.DataFrame, nx.DiGraph, dict[str, Any]]:
    """Generate a community-partitioned synthetic financial network with hard legitimate hubs.

    Legitimate patterns include payroll runs, merchant fan-in hubs, family shared-device groups,
    and corporate treasury flows. Suspicious cohorts cover fan-in mules, rapid pass-throughs,
    circular rings, and multi-customer shared-device syndicates.
    """
    if profile not in NETWORK_PROFILES:
        raise ValueError(f"Unsupported network profile: {profile}")

    n_accts, n_txns, n_comms = NETWORK_PROFILES[profile]
    rng = np.random.default_rng(seed)

    # Assign accounts deterministically to communities (last 20% of communities are unseen holdout)
    acct_comm = rng.integers(0, n_comms, size=n_accts)
    holdout_start_comm = max(1, int(math.floor(n_comms * 0.80)))

    # Mark suspicious communities across BOTH train and unseen holdout
    n_susp = max(2, int(round(n_comms * suspicious_community_rate)))
    rng_comm = np.random.default_rng(seed + 17)
    train_susp = rng_comm.choice(
        np.arange(0, holdout_start_comm),
        size=max(1, int(round(n_susp * 0.80))),
        replace=False,
    )
    holdout_susp = rng_comm.choice(
        np.arange(holdout_start_comm, n_comms),
        size=max(1, n_comms - holdout_start_comm)
        if (n_comms - holdout_start_comm) == 1
        else max(1, int(round(n_susp * 0.25))),
        replace=False,
    )
    susp_comms = set(train_susp.tolist()) | set(holdout_susp.tolist())

    # Also mark ~12% of legitimate communities as "LEGIT_SHARED_OR_MERCHANT"
    # (payroll / merchant fan-in / family shared devices / corporate clearing)
    normal_comms = [c for c in range(n_comms) if c not in susp_comms]
    hard_legit_comms = set(normal_comms[::5])

    acct_is_mule = np.zeros(n_accts, dtype=int)
    acct_is_stealth = np.zeros(n_accts, dtype=int)
    acct_archetype = np.array(["RETAIL_NORMAL"] * n_accts, dtype=object)
    shared_device_cnt = rng.uniform(1.0, 1.8, size=n_accts)
    auth_anom_rate = rng.uniform(0.0, 0.08, size=n_accts)
    dev_unrec_ratio = rng.uniform(0.0, 0.14, size=n_accts)
    rel_age_days = rng.uniform(45.0, 900.0, size=n_accts)
    connected_alerts = np.zeros(n_accts, dtype=float)
    is_merchant_or_corp = np.zeros(n_accts, dtype=float)

    # Overlapping benign noise: ~14% of normal users travel, replace phones, or share family Wi-Fi
    noisy_normal_mask = rng.random(n_accts) < 0.14
    shared_device_cnt[noisy_normal_mask] = rng.uniform(1.8, 3.8, size=noisy_normal_mask.sum())
    auth_anom_rate[noisy_normal_mask] = rng.uniform(0.05, 0.30, size=noisy_normal_mask.sum())
    dev_unrec_ratio[noisy_normal_mask] = rng.uniform(0.10, 0.42, size=noisy_normal_mask.sum())
    connected_alerts[noisy_normal_mask] = rng.choice(
        [0.0, 1.0], size=noisy_normal_mask.sum(), p=[0.75, 0.25]
    )

    for idx_hl, c in enumerate(sorted(hard_legit_comms)):
        members = np.where(acct_comm == c)[0]
        if len(members) > 0:
            acct_archetype[members] = (
                "LEGIT_CORPORATE_TREASURY" if idx_hl % 2 == 0 else "LEGIT_MERCHANT_HUB"
            )
            is_merchant_or_corp[members] = 1.0
            # Family/corporate shared device or merchant high fan-in
            shared_device_cnt[members] = rng.uniform(1.8, 4.2, size=len(members))
            rel_age_days[members] = rng.uniform(120.0, 1100.0, size=len(members))
            auth_anom_rate[members] = rng.uniform(0.01, 0.14, size=len(members))
            dev_unrec_ratio[members] = rng.uniform(0.02, 0.20, size=len(members))

    for c in susp_comms:
        members = np.where(acct_comm == c)[0]
        if len(members) == 0:
            continue
        # Only ~65% of accounts in a suspicious community act as mules (rest are benign neighbors)
        pick = max(1, int(round(len(members) * 0.65)))
        mules = rng.choice(members, size=pick, replace=False)
        acct_is_mule[mules] = 1
        acct_archetype[mules] = "SYNTHETIC_MULE_COHORT"
        # Overlapping distributions: ~25% of mules are stealthy with older accounts/fewer alerts
        stealth_mask = rng.random(len(mules)) < 0.25
        acct_is_stealth[mules] = stealth_mask.astype(int)
        shared_device_cnt[mules] = np.where(
            stealth_mask,
            rng.uniform(1.2, 2.8, size=len(mules)),
            rng.uniform(2.0, 5.8, size=len(mules)),
        )
        auth_anom_rate[mules] = np.where(
            stealth_mask,
            rng.uniform(0.05, 0.24, size=len(mules)),
            rng.uniform(0.14, 0.55, size=len(mules)),
        )
        dev_unrec_ratio[mules] = np.where(
            stealth_mask,
            rng.uniform(0.08, 0.35, size=len(mules)),
            rng.uniform(0.20, 0.78, size=len(mules)),
        )
        rel_age_days[mules] = np.where(
            stealth_mask,
            rng.uniform(40.0, 260.0, size=len(mules)),
            rng.uniform(3.0, 48.0, size=len(mules)),
        )
        connected_alerts[mules] = np.where(
            stealth_mask,
            rng.choice([0.0, 1.0], size=len(mules), p=[0.6, 0.4]),
            rng.integers(1, 4, size=len(mules)),
        )

    # Incomplete/noisy telemetry simulation (~8% missing device/auth telemetry rates)
    missing_tel_mask = rng.random(n_accts) < 0.08
    noisy_dev_unrec = dev_unrec_ratio.copy()
    noisy_auth_anom = auth_anom_rate.copy()
    noisy_dev_unrec[missing_tel_mask] = np.nan
    noisy_auth_anom[missing_tel_mask] = np.nan

    # Build directed transaction graph cleanly respecting community isolation for holdout accounts
    g = nx.DiGraph()
    for a in range(n_accts):
        g.add_node(a, comm=int(acct_comm[a]), is_mule=int(acct_is_mule[a]))

    # Edge generation: intra-community (85%) + cross-community within same partition
    is_holdout_acct = acct_comm >= holdout_start_comm
    train_pool = np.where(~is_holdout_acct)[0]
    holdout_pool = np.where(is_holdout_acct)[0]

    src_arr = rng.integers(0, n_accts, size=n_txns)
    dst_arr = np.empty(n_txns, dtype=np.int64)
    amt_arr = rng.lognormal(mean=11.0, sigma=1.1, size=n_txns)  # ~INR 600 - 20k

    # Precompute community member lists for fast edge generation
    comm_members = [np.where(acct_comm == c)[0] for c in range(n_comms)]

    for i in range(n_txns):
        s = int(src_arr[i])
        sc = int(acct_comm[s])
        # Holdout partition stays isolated from train partition so unseen communities never leak!
        if sc in susp_comms and rng.random() < 0.78 and len(comm_members[sc]) >= 2:
            # Concentrated mule layering / cycles inside community
            d = int(rng.choice(comm_members[sc]))
            amt_arr[i] *= 2.4
        elif sc in hard_legit_comms and rng.random() < 0.75 and len(comm_members[sc]) >= 2:
            # Hub/payroll traffic to community anchor 0
            d = (
                int(comm_members[sc][0])
                if s != comm_members[sc][0]
                else int(rng.choice(comm_members[sc]))
            )
            amt_arr[i] *= 1.9
        elif rng.random() < 0.70 and len(comm_members[sc]) >= 2:
            d = int(rng.choice(comm_members[sc]))
        else:
            pool = holdout_pool if is_holdout_acct[s] else train_pool
            d = int(rng.choice(pool)) if len(pool) > 1 else s
        if d == s:
            d = (s + 1) % n_accts
            if is_holdout_acct[s] != is_holdout_acct[d]:
                d = s
        dst_arr[i] = d

    # Aggregate into bounded directed edges
    for s, d, amt in zip(src_arr, dst_arr, amt_arr, strict=False):
        if s == d:
            continue
        si, di = int(s), int(d)
        amt_i = max(100, int(amt))
        if g.has_edge(si, di):
            g[si][di]["amount_paise"] += amt_i
            g[si][di]["txn_count"] += 1
        else:
            g.add_edge(si, di, amount_paise=amt_i, txn_count=1, max_amt=amt_i)

    # Compute graph algorithms separately on TRAIN subgraph vs HOLDOUT subgraph (zero leakage!)
    def _extract_partition_features(sub_nodes: np.ndarray) -> list[dict[str, Any]]:
        sub_dg = g.subgraph(sub_nodes).copy()
        try:
            pr = (
                nx.pagerank(sub_dg, alpha=0.85, max_iter=200, tol=1e-4)
                if sub_dg.number_of_nodes() > 0
                else {}
            )
        except nx.PowerIterationFailedConvergence:
            pr = {n: 1.0 / sub_dg.number_of_nodes() for n in sub_dg.nodes()}
        sub_ug = sub_dg.to_undirected()
        try:
            comms = list(nx.community.louvain_communities(sub_ug, seed=seed))
        except Exception:
            comms = list(nx.connected_components(sub_ug))
        node_comm_info: dict[int, tuple[int, float]] = {}
        for cm in comms:
            dens = float(nx.density(sub_dg.subgraph(cm))) if len(cm) > 1 else 0.0
            for nid in cm:
                node_comm_info[nid] = (len(cm), dens)

        # Cycle check bounded by SCC
        cycle_nodes: set[int] = set()
        for scc in nx.strongly_connected_components(sub_dg):
            if 2 <= len(scc) <= 15:
                cycle_nodes.update(scc)

        rows = []
        for aid in sub_nodes:
            a = int(aid)
            in_e = list(sub_dg.in_edges(a, data=True))
            out_e = list(sub_dg.out_edges(a, data=True))
            in_sum = sum(d["amount_paise"] for _, _, d in in_e)
            out_sum = sum(d["amount_paise"] for _, _, d in out_e)
            tot_cnt = sum(d["txn_count"] for _, _, d in in_e) + sum(
                d["txn_count"] for _, _, d in out_e
            )
            max_amt = max(
                [d.get("max_amt", d["amount_paise"]) for _, _, d in in_e + out_e] or [100]
            )
            avg_amt = (in_sum + out_sum) / max(1, tot_cnt)
            c_sz, c_dens = node_comm_info.get(a, (1, 0.0))
            pass_through = min(2.0, out_sum / float(in_sum)) if in_sum > 0 else 0.0
            nbrs = {u for u, _, _ in in_e} | {v for _, v, _ in out_e}
            nbr_al_avg = (
                sum(float(connected_alerts[n]) for n in nbrs) / float(len(nbrs)) if nbrs else 0.0
            )
            flow_sym = (
                min(in_sum, out_sum) / float(max(1, max(in_sum, out_sum)))
                if (in_sum > 0 and out_sum > 0)
                else 0.0
            )
            two_hop = (
                1.0
                if (
                    in_e
                    and out_e
                    and any(
                        sub_dg.out_degree(v) >= 1 and sub_dg.in_degree(v) >= 1
                        for _, v, _ in out_e
                    )
                )
                else 0.0
            )

            rows.append(
                {
                    "account_id": a,
                    "community_id": int(acct_comm[a]),
                    "is_holdout": int(is_holdout_acct[a]),
                    "archetype": str(acct_archetype[a]),
                    "is_stealth_mule": int(acct_is_stealth[a]),
                    # Transaction-only proxy features
                    "avg_txn_amount_log": round(math.log1p(avg_amt), 4),
                    "max_txn_amount_log": round(math.log1p(max_amt), 4),
                    "txn_velocity_24h": round(tot_cnt / 7.0, 3),
                    "new_beneficiary_ratio": round(
                        min(1.0, len(out_e) / max(1.0, float(tot_cnt))), 3
                    ),
                    "device_unrecognized_ratio": None
                    if math.isnan(float(noisy_dev_unrec[a]))
                    else round(float(noisy_dev_unrec[a]), 3),
                    "auth_anomaly_rate": None
                    if math.isnan(float(noisy_auth_anom[a]))
                    else round(float(noisy_auth_anom[a]), 3),
                    "is_merchant_or_corporate": float(is_merchant_or_corp[a]),
                    # Graph-only features (computed strictly inside partition, zero label leakage!)
                    "in_degree": float(len(in_e)),
                    "out_degree": float(len(out_e)),
                    "weighted_degree_log": round(math.log1p(in_sum + out_sum), 4),
                    "counterparty_diversity": float(
                        len({u for u, _, _ in in_e} | {v for _, v, _ in out_e})
                    ),
                    "pagerank": round(float(pr.get(a, 0.0)), 6),
                    "community_size": float(c_sz),
                    "community_density": round(c_dens, 4),
                    "shared_device_count": round(float(shared_device_cnt[a]), 2),
                    "pass_through_ratio": round(pass_through, 4),
                    "cycle_participation": 1.0 if a in cycle_nodes else 0.0,
                    "relationship_age_days": round(float(rel_age_days[a]), 2),
                    "connected_alert_count": float(connected_alerts[a]),
                    "neighbor_alert_avg": round(float(nbr_al_avg), 4),
                    "flow_symmetry": round(float(flow_sym), 4),
                    "two_hop_pass_through": two_hop,
                    "is_mule": int(acct_is_mule[a]),
                }
            )
        return rows

    all_rows = _extract_partition_features(train_pool) + _extract_partition_features(holdout_pool)
    df = pd.DataFrame(all_rows)
    meta = {
        "profile": profile,
        "seed": seed,
        "total_accounts": int(len(df)),
        "total_edges": int(g.number_of_edges()),
        "total_transactions_simulated": n_txns,
        "mule_accounts": int(df["is_mule"].sum()),
        "holdout_accounts": int((df["is_holdout"] == 1).sum()),
        "holdout_mules": int(df.loc[df["is_holdout"] == 1, "is_mule"].sum()),
        "hard_legit_accounts": int((df["archetype"] == "LEGIT_SHARED_OR_MERCHANT").sum()),
    }
    return df, g, meta


def evaluate_graph_ml_experiment(
    *, profile: str = "small", seed: int = 20261226
) -> dict[str, Any]:
    """Compare Naive vs Contextual Graph Rules and ML on unseen noisy communities."""
    t0 = time.perf_counter()
    df, _, meta = generate_synthetic_financial_network(profile=profile, seed=seed)

    train_df = df[df["is_holdout"] == 0].copy()
    test_df = df[df["is_holdout"] == 1].copy()

    # Impute missing telemetry using ONLY training medians (zero holdout leakage)
    for col in TXN_ONLY_FEATURES + GRAPH_ONLY_FEATURES:
        tr_med = float(train_df[col].median()) if col in train_df.columns else 0.0
        if math.isnan(tr_med):
            tr_med = 0.0
        train_df[col] = train_df[col].fillna(tr_med)
        test_df[col] = test_df[col].fillna(tr_med)

    y_train = train_df["is_mule"].to_numpy(dtype=int)
    y_test = test_df["is_mule"].to_numpy(dtype=int)

    hard_legit_mask = (
        test_df["archetype"].isin(["LEGIT_MERCHANT_HUB", "LEGIT_CORPORATE_TREASURY"])
    ).to_numpy(dtype=bool)
    merchant_mask = (test_df["archetype"] == "LEGIT_MERCHANT_HUB").to_numpy(dtype=bool)
    corp_mask = (test_df["archetype"] == "LEGIT_CORPORATE_TREASURY").to_numpy(dtype=bool)
    stealth_mask = (test_df["is_stealth_mule"] == 1).to_numpy(dtype=bool)

    def _eval_preds(name: str, probs: np.ndarray, thresh: float = 0.5) -> dict[str, Any]:
        preds = (probs >= thresh).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()
        fpr = float(fp / max(1, fp + tn))
        legit_hub_fpr = float(preds[hard_legit_mask].mean()) if hard_legit_mask.sum() > 0 else 0.0
        merch_fpr = float(preds[merchant_mask].mean()) if merchant_mask.sum() > 0 else 0.0
        corp_fpr = float(preds[corp_mask].mean()) if corp_mask.sum() > 0 else 0.0
        stealth_rec = float(preds[stealth_mask].mean()) if stealth_mask.sum() > 0 else 0.0
        return {
            "variant": name,
            "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
            "pr_auc": round(float(average_precision_score(y_test, probs)), 4)
            if y_test.sum() > 0
            else None,
            "fpr": round(fpr, 4),
            "fnr": round(float(fn / max(1, fn + tp)), 4),
            "legitimate_hub_fpr": round(legit_hub_fpr, 4),
            "merchant_hub_fpr": round(merch_fpr, 4),
            "corporate_account_fpr": round(corp_fpr, 4),
            "stealth_mule_recall": round(stealth_rec, 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        }

    experiments: list[dict[str, Any]] = []

    # 1a. Naive Deterministic Graph Baseline (Phase 5 pre-remediation baseline)
    naive_probs = np.clip(
        (test_df["pass_through_ratio"].to_numpy() * 0.35)
        + (np.minimum(1.0, test_df["shared_device_count"].to_numpy() / 4.0) * 0.35)
        + (np.minimum(1.0, test_df["connected_alert_count"].to_numpy() / 2.0) * 0.30),
        0.0,
        1.0,
    )
    naive_res = _eval_preds("naive_deterministic_graph_rules_before", naive_probs, 0.45)
    experiments.append(naive_res)

    # 1b. Contextual Deterministic Graph Baseline (Phase 7 Remediation Gate)
    # Combines temporal velocity, counterparty diversity, multi-hop layering,
    # neighborhood risk affinity & hub suppression without weakening hub precision.
    pt = np.minimum(1.0, test_df["pass_through_ratio"].to_numpy() / 1.2)
    sd = np.minimum(1.0, np.maximum(0.0, test_df["shared_device_count"].to_numpy() - 1.5) / 3.5)
    al = np.minimum(1.0, test_df["connected_alert_count"].to_numpy() / 2.0)
    auth_sig = np.minimum(1.0, test_df["auth_anomaly_rate"].to_numpy() / 0.30)
    dev_sig = np.minimum(1.0, test_df["device_unrecognized_ratio"].to_numpy() / 0.40)
    new_acct_sig = np.where(test_df["relationship_age_days"].to_numpy() < 50.0, 1.0, 0.15)
    nbr_al = np.minimum(1.0, test_df["neighbor_alert_avg"].to_numpy() / 0.75)
    sym = test_df["flow_symmetry"].to_numpy()
    two_hop_sig = test_df["two_hop_pass_through"].to_numpy()
    vel_div = np.minimum(
        1.0,
        (test_df["txn_velocity_24h"].to_numpy() / 2.2)
        * (test_df["counterparty_diversity"].to_numpy() / 5.0),
    )

    is_hub = test_df["is_merchant_or_corporate"].to_numpy() > 0.5
    ev_topology = ((pt >= 0.45) | (test_df["cycle_participation"].to_numpy() > 0.5)).astype(int)
    ev_infra = (test_df["shared_device_count"].to_numpy() >= 2.2).astype(int)
    ev_behav = ((auth_sig >= 0.35) | (dev_sig >= 0.40) | (al >= 0.50)).astype(int)
    ev_layering = ((sym >= 0.40) & (nbr_al >= 0.30) & (two_hop_sig > 0.5) & (~is_hub)).astype(int)
    independent_evidence = ev_topology + ev_infra + ev_behav + ev_layering

    is_corp_or_aged_hub = (
        is_hub
        & (test_df["relationship_age_days"].to_numpy() >= 90.0)
        & (al == 0.0)
        & (auth_sig < 0.60)
    )
    cd = np.minimum(1.0, test_df["community_density"].to_numpy() / 0.45)
    cyc = test_df["cycle_participation"].to_numpy()
    ctx_raw = (
        0.16 * pt
        + 0.14 * sd
        + 0.18 * al
        + 0.12 * auth_sig
        + 0.08 * dev_sig
        + 0.06 * new_acct_sig
        + 0.10 * np.maximum(cd, cyc)
        + 0.10 * np.minimum(1.0, 0.55 * nbr_al + 0.45 * sym * two_hop_sig)
        + 0.06 * vel_div
    )
    # Suppress aged merchant/corporate hubs; preserve multi-hop stealth mule sensitivity
    ctx_probs = np.where(
        is_corp_or_aged_hub,
        ctx_raw * 0.42,
        np.where(independent_evidence >= 2, np.maximum(ctx_raw, 0.42 * nbr_al), ctx_raw * 0.85),
    )
    ctx_probs = np.clip(ctx_probs, 0.0, 1.0)
    ctx_res = _eval_preds("deterministic_graph_rules", ctx_probs, 0.40)
    experiments.append(ctx_res)

    # 2. Transaction-only Random Forest (Phase 4 style baseline on same accounts)
    rf_txn = RandomForestClassifier(
        n_estimators=80, max_depth=8, class_weight="balanced", random_state=seed
    )
    rf_txn.fit(train_df[TXN_ONLY_FEATURES].to_numpy(), y_train)
    experiments.append(
        _eval_preds(
            "txn_only_random_forest",
            rf_txn.predict_proba(test_df[TXN_ONLY_FEATURES].to_numpy())[:, 1],
        )
    )

    # 3. Graph-only models (LR, RF, Isolation Forest)
    scl_g = StandardScaler()
    xg_tr = scl_g.fit_transform(train_df[GRAPH_ONLY_FEATURES].to_numpy())
    xg_te = scl_g.transform(test_df[GRAPH_ONLY_FEATURES].to_numpy())

    lr_g = LogisticRegression(max_iter=400, class_weight="balanced", random_state=seed)
    lr_g.fit(xg_tr, y_train)
    experiments.append(
        _eval_preds("graph_only_logistic_regression", lr_g.predict_proba(xg_te)[:, 1])
    )

    rf_g = RandomForestClassifier(
        n_estimators=80, max_depth=8, class_weight="balanced", random_state=seed
    )
    rf_g.fit(train_df[GRAPH_ONLY_FEATURES].to_numpy(), y_train)
    experiments.append(
        _eval_preds(
            "graph_only_random_forest",
            rf_g.predict_proba(test_df[GRAPH_ONLY_FEATURES].to_numpy())[:, 1],
        )
    )

    iso_g = IsolationForest(contamination=max(0.02, float(y_train.mean())), random_state=seed)
    iso_g.fit(xg_tr)
    iso_raw = -iso_g.decision_function(xg_te)
    iso_probs = 1.0 / (1.0 + np.exp(-3.0 * iso_raw))
    experiments.append(_eval_preds("graph_only_isolation_forest", iso_probs, 0.55))

    # 4. Combined Transaction + Graph XGBoost & Random Forest
    comb_cols = TXN_ONLY_FEATURES + GRAPH_ONLY_FEATURES
    rf_comb = RandomForestClassifier(
        n_estimators=100, max_depth=9, class_weight="balanced", random_state=seed
    )
    rf_comb.fit(train_df[comb_cols].to_numpy(), y_train)
    experiments.append(
        _eval_preds(
            "combined_txn_graph_random_forest",
            rf_comb.predict_proba(test_df[comb_cols].to_numpy())[:, 1],
        )
    )

    pos = max(1, int(y_train.sum()))
    neg = max(1, int((y_train == 0).sum()))
    xgb_comb = XGBClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.08,
        scale_pos_weight=min(10.0, neg / pos),
        eval_metric="logloss",
        random_state=seed,
    )
    xgb_comb.fit(train_df[comb_cols].to_numpy(), y_train)
    experiments.append(
        _eval_preds(
            "combined_txn_graph_xgboost",
            xgb_comb.predict_proba(test_df[comb_cols].to_numpy())[:, 1],
        )
    )

    remediation_summary = {
        "before_precision": naive_res["precision"],
        "after_precision": ctx_res["precision"],
        "before_fpr": naive_res["fpr"],
        "after_fpr": ctx_res["fpr"],
        "before_legit_hub_fpr": naive_res["legitimate_hub_fpr"],
        "after_legit_hub_fpr": ctx_res["legitimate_hub_fpr"],
        "fpr_reduction_pct": round(
            100.0 * (naive_res["fpr"] - ctx_res["fpr"]) / max(1e-6, naive_res["fpr"]), 2
        ),
        "legit_hub_fpr_reduction_pct": round(
            100.0
            * (naive_res["legitimate_hub_fpr"] - ctx_res["legitimate_hub_fpr"])
            / max(1e-6, naive_res["legitimate_hub_fpr"]),
            2,
        ),
    }

    return {
        "experimental_status": "EXPERIMENTAL_SYNTHETIC_ONLY",
        "gnn_note": (
            "Graph Neural Networks (GNN) omitted in Phase 5 per CPU budget; "
            "planned as future research extension."
        ),
        "network_metadata": meta,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "remediation_summary": remediation_summary,
        "comparisons": experiments,
    }
