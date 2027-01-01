"""Local maintenance for all billing cycles in the active database."""

from . import collector, policy_events, state, traffic, unassigned


def clear(db):
    """Reset statistics with the passive meter stopped and the caller holding a write lock.

    Keep closed collector checkpoints so a retry cannot admit the old counters again.
    The caller owns the transaction and may run additional checks before committing.
    """
    if not db.in_transaction or not db.execute("PRAGMA foreign_keys").fetchone()[0]:
        raise ValueError("Open a write transaction with foreign keys enabled.")
    if collector.current_generation(db) is not None:
        raise ValueError("Finish the active collector generation before resetting usage.")

    db.execute("SAVEPOINT usage_reset")
    try:
        unassigned.clear(db)
        policy_events.clear(db)
        db.execute("DELETE FROM device_conflicts")
        db.execute("DELETE FROM recent_usage")
        db.execute("DELETE FROM outage_polls")
        db.execute("DELETE FROM outage_credits")
        db.execute("DELETE FROM usage_reviews")
        db.execute("DELETE FROM usage_events")
        from . import kernel_meter

        kernel_meter.clear(db)
        # Bulk-delete service detail before the ledger to avoid per-reading deletes.
        # Foreign keys also remove traffic anchors and infrastructure patrol mappings.
        for table in (
            "personal_sites",
            "service_usage",
            "usage",
            "infrastructure_usage",
            "traffic_hours",
            "detection_hours",
        ):
            db.execute(f"DELETE FROM {table}")
            if db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise RuntimeError("Usage records remain after the reset.")
        db.execute(
            "UPDATE traffic_state SET drops=0, unsupported=0, last_unsupported=0, counter_gaps=0 WHERE id=1"
        )

        cfg = state.config(db)
        info = traffic.status(db, cfg, totals=True)
        if (
            any(state.totals(db, cfg).values())
            or any(collector.infrastructure_totals(db, cfg).values())
            or info["observed"]
            or info["drops"]
            or info["unsupported"]
            or info["last_unsupported"]
            or any(info["detection"].values())
        ):
            raise RuntimeError("Usage totals were not cleared.")
        state.audit(db, "Local console", "Reset all usage, traffic statistics and policy alerts.")
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Usage reset failed the foreign key check.")
    except BaseException:
        db.execute("ROLLBACK TO usage_reset")
        raise
    finally:
        db.execute("RELEASE usage_reset")
