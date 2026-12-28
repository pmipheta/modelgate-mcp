from modelgate_mcp.auth import Principal


def make_principal(service, role="operator", name=None) -> Principal:
    created = service.create_token(name or f"{role}-user", role)
    principal = service.authenticate(created["token"])
    assert principal is not None
    return principal


def make_dataset(service, principal, name="credit-card-fraud", version="1.0.0", **overrides):
    payload = {
        "uri": "s3://ml-artifacts/credit-card-fraud/v1.csv",
        "description": "Chronological card-transaction snapshot",
        "sha256": "a" * 64,
        "bytes": 123456,
        "row_count": 284807,
        "schema": [{"name": "amount", "type": "number", "nullable": False}],
        "tags": ["risk", "training"],
        "metadata": {"pii": False},
    }
    payload.update(overrides)
    return service.register_dataset(principal, name, version, **payload)


def make_run(service, principal, dataset, experiment="fraud-detection", name="rf-v1", **overrides):
    payload = {
        "dataset_refs": [dataset["id"]],
        "params": {"n_estimators": 200, "max_depth": 5},
        "metrics": {"pr_auc": 0.78, "latency_ms": 40.0},
        "code_version": "abc123",
        "env_hash": "sha256:env1",
        "manifest": {"seed": 42},
        "notes": "calibrated random forest",
    }
    payload.update(overrides)
    return service.log_run(principal, experiment, name, **payload)
