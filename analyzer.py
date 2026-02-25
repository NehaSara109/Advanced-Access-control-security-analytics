import os
import hashlib
from collections import defaultdict, deque

import pandas as pd
from sklearn.ensemble import IsolationForest


EMPTY_ALERTS = pd.DataFrame(
    columns=[
        "timestamp",
        "room",
        "card",
        "user_type",
        "access_status",
        "risk_score",
        "severity",
        "response_action",
        "block_until",
        "trust_score",
        "challenge_required",
        "challenge_status",
        "lottery_trap_triggered",
        "biometric_required",
        "biometric_status",
        "biometric_confidence",
        "reasons",
        "source",
    ]
)


def _severity_from_risk(risk_score):
    if risk_score >= 15:
        return "critical"
    if risk_score >= 10:
        return "high"
    if risk_score >= 6:
        return "medium"
    return "low"


def _load_honey_tokens():
    # Format: HNY123,HNY456
    tokens = os.getenv("HONEYTOKENS", "")
    return {token.strip().lower() for token in tokens.split(",") if token.strip()}


def _load_sensitive_rooms():
    rooms = os.getenv("SENSITIVE_ROOMS", "")
    return {room.strip() for room in rooms.split(",") if room.strip()}


def _load_lottery_trap_rooms():
    rooms = os.getenv("LOTTERY_TRAP_ROOMS", "")
    return sorted({room.strip() for room in rooms.split(",") if room.strip()})


def _active_lottery_traps(candidate_rooms, event_date, active_count):
    if not candidate_rooms or active_count <= 0:
        return set()
    ranked = sorted(
        candidate_rooms,
        key=lambda room: hashlib.sha256(f"{event_date.isoformat()}|{room}".encode("utf-8")).hexdigest(),
    )
    return set(ranked[: min(active_count, len(ranked))])


def _response_action_from_risk(risk_score, reasons):
    joined_reasons = " ".join(reasons).lower()
    if "honey token" in joined_reasons:
        return "immediate_block_and_escalate"
    if "lottery trap" in joined_reasons:
        return "immediate_block_and_escalate"
    if risk_score >= 20:
        return "immediate_block_and_escalate"
    if risk_score >= 12:
        return "temporary_block"
    if risk_score >= 9:
        return "step_up_challenge"
    if risk_score >= 6:
        return "watchlist_and_alert"
    return "log_only"


def _build_alert(
    row,
    risk,
    reasons,
    source,
    block_until=None,
    trust_score=100,
    challenge_required=False,
    challenge_status="not_required",
    lottery_trap_triggered=False,
    biometric_required=False,
    biometric_status="not_used",
    biometric_confidence=None,
):
    return {
        "timestamp": row["timestamp"],
        "room": row["room_number"],
        "card": row["card_id"],
        "user_type": row["user_type"],
        "access_status": row["access_status"],
        "risk_score": int(risk),
        "severity": _severity_from_risk(risk),
        "response_action": _response_action_from_risk(risk, reasons),
        "block_until": block_until.isoformat() if block_until is not None else None,
        "trust_score": int(max(0, min(100, trust_score))),
        "challenge_required": bool(challenge_required),
        "challenge_status": challenge_status,
        "lottery_trap_triggered": bool(lottery_trap_triggered),
        "biometric_required": bool(biometric_required),
        "biometric_status": biometric_status,
        "biometric_confidence": (
            float(biometric_confidence) if biometric_confidence is not None and pd.notna(biometric_confidence) else None
        ),
        "reasons": ", ".join(reasons),
        "source": source,
    }


def analyze_logs(file_path):
    df = pd.read_csv(file_path)
    if df.empty:
        return EMPTY_ALERTS.copy()

    required_cols = {"timestamp", "card_id", "access_status", "room_number", "user_type"}
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])
    if df.empty:
        return EMPTY_ALERTS.copy()

    df["hour"] = df["timestamp"].dt.hour
    df["access_status"] = df["access_status"].astype(str).str.lower()
    df["user_type"] = df["user_type"].astype(str).str.lower()
    df["card_id"] = df["card_id"].astype(str).str.lower()
    df["room_number"] = df["room_number"].astype(str)
    if "biometric_status" not in df.columns:
        df["biometric_status"] = "not_used"
    if "biometric_confidence" not in df.columns:
        df["biometric_confidence"] = pd.NA
    df["biometric_status"] = df["biometric_status"].astype(str).str.lower()
    df["biometric_confidence"] = pd.to_numeric(df["biometric_confidence"], errors="coerce")
    df = df.sort_values("timestamp").reset_index(drop=True)

    deny_threshold = int(os.getenv("AUTO_BLOCK_DENIES", "5"))
    deny_window_minutes = int(os.getenv("AUTO_BLOCK_WINDOW_MIN", "5"))
    block_minutes = int(os.getenv("AUTO_BLOCK_DURATION_MIN", "30"))
    challenge_threshold = int(os.getenv("ADAPTIVE_CHALLENGE_THRESHOLD", "10"))
    challenge_fail_window_minutes = int(os.getenv("CHALLENGE_FAIL_WINDOW_MIN", "20"))
    challenge_fail_threshold = int(os.getenv("CHALLENGE_FAIL_THRESHOLD", "2"))
    challenge_fail_block_minutes = int(os.getenv("CHALLENGE_FAIL_BLOCK_MIN", "45"))
    lottery_active_count = int(os.getenv("LOTTERY_ACTIVE_TRAPS_COUNT", "2"))
    biometric_stepup_threshold = int(os.getenv("BIOMETRIC_STEPUP_THRESHOLD", "9"))
    biometric_fail_threshold = int(os.getenv("BIOMETRIC_FAIL_THRESHOLD", "3"))
    biometric_fail_window_minutes = int(os.getenv("BIOMETRIC_FAIL_WINDOW_MIN", "30"))
    biometric_fail_block_minutes = int(os.getenv("BIOMETRIC_FAIL_BLOCK_MIN", "60"))
    biometric_low_conf_threshold = float(os.getenv("BIOMETRIC_LOW_CONF_THRESHOLD", "0.65"))

    transition_df = df.copy()
    transition_df["prev_room"] = transition_df.groupby("card_id")["room_number"].shift(1)
    transition_df = transition_df.dropna(subset=["prev_room"])
    transition_counts = (
        transition_df.groupby(["user_type", "prev_room", "room_number"]).size().to_dict()
    )

    honey_tokens = _load_honey_tokens()
    sensitive_rooms = _load_sensitive_rooms()
    lottery_rooms = _load_lottery_trap_rooms()
    alerts = []
    denied_history = defaultdict(deque)
    challenge_fail_history = defaultdict(deque)
    biometric_fail_history = defaultdict(deque)
    blocked_until = {}
    trust_scores = defaultdict(lambda: 100)
    seen_card_rooms = defaultdict(set)
    last_room_by_card = {}
    last_ts_by_card = {}
    pair_sensitive_follow_counts = defaultdict(int)

    for _, row in df.iterrows():
        card_id = row["card_id"]
        timestamp = row["timestamp"]
        risk = 0
        reasons = []
        row_block_until = None
        current_trust = trust_scores[card_id]
        challenge_required = False
        challenge_status = "not_required"
        lottery_trap_triggered = False
        biometric_required = False
        biometric_status = row["biometric_status"]
        biometric_confidence = row["biometric_confidence"]

        existing_block = blocked_until.get(card_id)
        if existing_block is not None and timestamp <= existing_block:
            risk += 18
            reasons.append("Access attempt while card is temporarily blocked")
            row_block_until = existing_block

        if 0 <= row["hour"] <= 5:
            risk += 6
            reasons.append("Abnormal hour access")

        card_deny_events = denied_history[card_id]
        deny_window_start = timestamp - pd.Timedelta(minutes=deny_window_minutes)
        while card_deny_events and card_deny_events[0] < deny_window_start:
            card_deny_events.popleft()
        if row["access_status"] == "denied":
            card_deny_events.append(timestamp)

        if len(card_deny_events) >= deny_threshold:
            risk += 9
            reasons.append("Brute-force style denied attempts")
            block_expiry = timestamp + pd.Timedelta(minutes=block_minutes)
            previous_expiry = blocked_until.get(card_id)
            if previous_expiry is None or block_expiry > previous_expiry:
                blocked_until[card_id] = block_expiry
            row_block_until = blocked_until[card_id]
            reasons.append(
                f"Auto-block active until {row_block_until.isoformat()} after repeated denied attempts"
            )

        recent_usage = df[
            (df["card_id"] == card_id)
            & (df["timestamp"] >= timestamp - pd.Timedelta(minutes=3))
            & (df["timestamp"] <= timestamp)
        ]
        if len(recent_usage["room_number"].unique()) > 1:
            risk += 8
            reasons.append("Card used in multiple rooms quickly")

        if row["user_type"] == "master":
            risk += 5
            reasons.append("Master key usage")

        if sensitive_rooms and row["room_number"] in sensitive_rooms and row["room_number"] not in seen_card_rooms[card_id]:
            risk += 12
            reasons.append("First-time access to sensitive zone")

        prev_room = last_room_by_card.get(card_id)
        prev_ts = last_ts_by_card.get(card_id)
        if prev_room is not None and prev_ts is not None and prev_room != row["room_number"]:
            key = (row["user_type"], prev_room, row["room_number"])
            if transition_counts.get(key, 0) <= 1 and (timestamp - prev_ts) <= pd.Timedelta(minutes=15):
                risk += 9
                reasons.append("Route fingerprint drift from normal movement pattern")

        # "Impossible path" heuristic: too many distinct rooms in a short window.
        impossible_path_window = df[
            (df["card_id"] == card_id)
            & (df["timestamp"] >= timestamp - pd.Timedelta(minutes=10))
            & (df["timestamp"] <= timestamp)
        ]
        if len(impossible_path_window["room_number"].unique()) >= 3:
            risk += 10
            reasons.append("Impossible movement path across multiple rooms")

        # Honey token / canary credential tripwire.
        if card_id in honey_tokens:
            risk += 20
            reasons.append("Honey token accessed")

        event_day = timestamp.date()
        active_lottery_traps = _active_lottery_traps(lottery_rooms, event_day, lottery_active_count)
        if row["room_number"] in active_lottery_traps:
            lottery_trap_triggered = True
            risk += 24
            reasons.append("Threat lottery trap triggered (active decoy room)")
            trap_block_expiry = timestamp + pd.Timedelta(minutes=max(60, block_minutes))
            previous_expiry = blocked_until.get(card_id)
            if previous_expiry is None or trap_block_expiry > previous_expiry:
                blocked_until[card_id] = trap_block_expiry
            row_block_until = blocked_until[card_id]
            reasons.append(
                f"Trap-trigger lockout active until {row_block_until.isoformat()}"
            )

        coordination_window = df[
            (df["room_number"] == row["room_number"])
            & (df["timestamp"] >= timestamp - pd.Timedelta(minutes=2))
            & (df["timestamp"] <= timestamp)
        ]
        if (
            coordination_window["card_id"].nunique() >= 3
            and (coordination_window["access_status"] == "denied").any()
        ):
            risk += 11
            reasons.append("Coordinated room-swarm pattern detected")

        if row["user_type"] == "master" and sensitive_rooms and row["room_number"] in sensitive_rooms:
            peer_window = df[
                (df["room_number"] == row["room_number"])
                & (df["timestamp"] >= timestamp - pd.Timedelta(minutes=10))
                & (df["timestamp"] <= timestamp + pd.Timedelta(minutes=10))
                & (df["user_type"] == "staff")
                & (df["access_status"] == "granted")
            ]
            if peer_window.empty:
                risk += 10
                reasons.append("Two-person rule bypass risk in sensitive zone")

        # Insider collusion heuristic 1:
        # repeated "leader -> follower" entry pattern into sensitive rooms.
        if sensitive_rooms and row["room_number"] in sensitive_rooms:
            lead_window = df[
                (df["timestamp"] >= timestamp - pd.Timedelta(minutes=2))
                & (df["timestamp"] < timestamp)
                & (df["room_number"] == row["room_number"])
                & (df["card_id"] != card_id)
            ]
            if not lead_window.empty:
                lead_card = str(lead_window.iloc[-1]["card_id"])
                pair_key = (lead_card, card_id, row["room_number"])
                pair_sensitive_follow_counts[pair_key] += 1
                if pair_sensitive_follow_counts[pair_key] >= 2:
                    risk += 13
                    reasons.append(
                        f"Insider-collusion pattern: {lead_card} repeatedly precedes {card_id} in sensitive room"
                    )

        # Insider collusion heuristic 2:
        # one card denied, partner card granted quickly on same room.
        piggyback_window = df[
            (df["timestamp"] >= timestamp - pd.Timedelta(minutes=1))
            & (df["timestamp"] < timestamp)
            & (df["room_number"] == row["room_number"])
            & (df["card_id"] != card_id)
            & (df["access_status"] == "denied")
        ]
        if row["access_status"] == "granted" and not piggyback_window.empty:
            denied_lead_card = str(piggyback_window.iloc[-1]["card_id"])
            risk += 12
            reasons.append(
                f"Possible collusion piggyback: {denied_lead_card} denied then {card_id} granted in same room"
            )

        challenge_relevant = (
            risk >= challenge_threshold
            or "Abnormal hour access" in reasons
            or "Route fingerprint drift from normal movement pattern" in reasons
        )
        if challenge_relevant:
            challenge_required = True
            if row["access_status"] == "denied":
                challenge_status = "challenge_failed_or_denied"
                challenge_fails = challenge_fail_history[card_id]
                fail_window_start = timestamp - pd.Timedelta(minutes=challenge_fail_window_minutes)
                while challenge_fails and challenge_fails[0] < fail_window_start:
                    challenge_fails.popleft()
                challenge_fails.append(timestamp)
                reasons.append("Adaptive challenge required and failed")
                if len(challenge_fails) >= challenge_fail_threshold:
                    fail_block_expiry = timestamp + pd.Timedelta(minutes=challenge_fail_block_minutes)
                    previous_expiry = blocked_until.get(card_id)
                    if previous_expiry is None or fail_block_expiry > previous_expiry:
                        blocked_until[card_id] = fail_block_expiry
                    row_block_until = blocked_until[card_id]
                    risk += 10
                    reasons.append(
                        f"Challenge-failure lockout active until {row_block_until.isoformat()}"
                    )
            else:
                challenge_status = "challenge_passed"
                reasons.append("Adaptive challenge passed before entry")

        biometric_relevant = (
            risk >= biometric_stepup_threshold
            or row["room_number"] in sensitive_rooms
            or challenge_required
        )
        if biometric_relevant:
            biometric_required = True
            if biometric_status != "passed":
                reasons.append("Biometric step-up required but not passed")
                risk += 10
                fail_events = biometric_fail_history[card_id]
                fail_window_start = timestamp - pd.Timedelta(minutes=biometric_fail_window_minutes)
                while fail_events and fail_events[0] < fail_window_start:
                    fail_events.popleft()
                fail_events.append(timestamp)
                if len(fail_events) >= biometric_fail_threshold:
                    bio_block_expiry = timestamp + pd.Timedelta(minutes=biometric_fail_block_minutes)
                    previous_expiry = blocked_until.get(card_id)
                    if previous_expiry is None or bio_block_expiry > previous_expiry:
                        blocked_until[card_id] = bio_block_expiry
                    row_block_until = blocked_until[card_id]
                    reasons.append(
                        f"Biometric failure burst lockout active until {row_block_until.isoformat()}"
                    )
                    risk += 12
            elif pd.notna(biometric_confidence) and float(biometric_confidence) < biometric_low_conf_threshold:
                risk += 7
                reasons.append(
                    f"Low biometric confidence ({float(biometric_confidence):.2f}) under step-up requirement"
                )

        trust_scores[card_id] = max(0, trust_scores[card_id] - int(risk * 0.8))
        current_trust = trust_scores[card_id]
        if risk == 0 and row["access_status"] == "granted" and 7 <= row["hour"] <= 20:
            trust_scores[card_id] = min(100, trust_scores[card_id] + 1)
            current_trust = trust_scores[card_id]

        if risk > 0:
            alerts.append(
                _build_alert(
                    row,
                    risk,
                    reasons,
                    source="rules",
                    block_until=row_block_until,
                    trust_score=current_trust,
                    challenge_required=challenge_required,
                    challenge_status=challenge_status,
                    lottery_trap_triggered=lottery_trap_triggered,
                    biometric_required=biometric_required,
                    biometric_status=biometric_status,
                    biometric_confidence=biometric_confidence,
                )
            )

        seen_card_rooms[card_id].add(row["room_number"])
        last_room_by_card[card_id] = row["room_number"]
        last_ts_by_card[card_id] = timestamp

    if len(df) >= 2:
        feature_df = df[["hour"]]
        model = IsolationForest(contamination=0.15, random_state=42)
        df["anomaly"] = model.fit_predict(feature_df)

        anomalies = df[df["anomaly"] == -1]
        for _, row in anomalies.iterrows():
            risk = 7
            reasons = ["Anomalous access timing"]
            card_id = row["card_id"]
            trust_scores[card_id] = max(0, trust_scores[card_id] - int(risk * 0.8))
            alerts.append(
                _build_alert(
                    row,
                    risk,
                    reasons,
                    source="isolation_forest",
                    trust_score=trust_scores[card_id],
                    challenge_required=False,
                    challenge_status="not_required",
                    lottery_trap_triggered=False,
                    biometric_required=False,
                    biometric_status=row["biometric_status"],
                    biometric_confidence=row["biometric_confidence"],
                )
            )

    if not alerts:
        return EMPTY_ALERTS.copy()

    alert_df = pd.DataFrame(alerts).sort_values("timestamp").reset_index(drop=True)
    return alert_df


def build_policy_baseline(file_path):
    df = pd.read_csv(file_path)
    required_cols = {"timestamp", "card_id", "access_status", "room_number", "user_type"}
    missing = required_cols - set(df.columns)
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])
    if df.empty:
        return {
            "allowed_by_type": {},
            "rooms": [],
            "user_types": [],
            "observed_cards": {},
            "denied_by_type_room": {},
        }

    df["access_status"] = df["access_status"].astype(str).str.lower()
    df["user_type"] = df["user_type"].astype(str).str.lower()
    df["card_id"] = df["card_id"].astype(str).str.lower()
    df["room_number"] = df["room_number"].astype(str)

    granted = df[df["access_status"] == "granted"]
    allowed_by_type = (
        granted.groupby("user_type")["room_number"].apply(lambda s: sorted(set(s.tolist()))).to_dict()
    )
    observed_cards = df.groupby("user_type")["card_id"].nunique().to_dict()
    denied_counts = (
        df[df["access_status"] == "denied"]
        .groupby(["user_type", "room_number"])
        .size()
        .to_dict()
    )

    return {
        "allowed_by_type": allowed_by_type,
        "rooms": sorted(df["room_number"].unique().tolist()),
        "user_types": sorted(df["user_type"].unique().tolist()),
        "observed_cards": observed_cards,
        "denied_by_type_room": denied_counts,
    }


def simulate_policy_change(baseline, target_user_type, action, target_room):
    user_type = str(target_user_type).lower()
    room = str(target_room)
    allowed_map = {
        k: set(v) for k, v in baseline.get("allowed_by_type", {}).items()
    }
    current_allowed = allowed_map.get(user_type, set())
    before_rooms = set(current_allowed)

    if action == "grant":
        current_allowed.add(room)
    elif action == "revoke":
        current_allowed.discard(room)
    else:
        raise ValueError("Action must be 'grant' or 'revoke'")

    after_rooms = set(current_allowed)
    added_rooms = sorted(after_rooms - before_rooms)
    removed_rooms = sorted(before_rooms - after_rooms)

    cards_count = int(baseline.get("observed_cards", {}).get(user_type, 0))
    denied_key = (user_type, room)
    denied_attempts_to_target = int(baseline.get("denied_by_type_room", {}).get(denied_key, 0))

    exposure_delta = len(added_rooms) * cards_count
    blocked_delta = len(removed_rooms) * cards_count
    risk_delta = (6 * exposure_delta) - (4 * blocked_delta)
    if denied_attempts_to_target > 0 and action == "grant":
        risk_delta += min(20, denied_attempts_to_target * 2)
    if denied_attempts_to_target > 0 and action == "revoke":
        risk_delta -= min(12, denied_attempts_to_target)

    return {
        "user_type": user_type,
        "action": action,
        "target_room": room,
        "cards_in_scope": cards_count,
        "added_rooms": added_rooms,
        "removed_rooms": removed_rooms,
        "exposure_delta": int(exposure_delta),
        "blocked_delta": int(blocked_delta),
        "denied_attempts_to_target": denied_attempts_to_target,
        "risk_delta": int(risk_delta),
        "post_rooms": sorted(after_rooms),
    }
