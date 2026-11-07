import uuid

from ..conftest import ORIGIN

__all__ = ["ORIGIN", "append"]


def append(ledger, project="proj-a", n=1, **kw):
    out = []
    for i in range(n):
        args = {
            "type": "agent_action",
            "actor": "alice@example.com",
            "actor_kind": "agent",
            "assurance": "declared",
            "payload": f"payload {i} for {project}".encode(),
            "idempotency_key": uuid.uuid4().hex,
        }
        args.update({k: v for k, v in kw.items() if k != "tag"})  # tag: readability only
        out.append(ledger.append(project, **args))
    return out
