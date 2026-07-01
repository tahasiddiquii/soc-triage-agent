"""Response planning — propose containment, never perform it.

Given a true-positive, this drafts the containment actions a responder would consider: block the
malicious indicators, isolate the host, disable the account, kill the process. Every action comes
back as ``PROPOSED``. Nothing here can execute; that requires a human approval token and is
enforced by the guardrail in ``guardrails.py``.
"""

from __future__ import annotations

from soc.schemas import Alert, ContainmentAction, ContainmentKind, Enrichment, MitreTechnique, Verdict

_CRED_ACCESS = {"T1003", "T1110", "T1078"}
_EXECUTION = {"T1059", "T1204", "T1105"}


def propose_containment(
    alert: Alert, enr: Enrichment, verdict: Verdict, techniques: list[MitreTechnique]
) -> list[ContainmentAction]:
    if verdict != Verdict.TRUE_POSITIVE:
        return []  # only confirmed incidents get a containment plan; ambiguous ones go to a human

    actions: list[ContainmentAction] = []
    tids = {t.id for t in techniques}

    for v in enr.ioc_verdicts:
        if v.malicious:
            actions.append(ContainmentAction(
                id=f"{alert.id}-block-{v.ioc.value}",
                kind=ContainmentKind.BLOCK_IOC,
                target=v.ioc.value,
                rationale=f"{v.ioc.type.value} {v.ioc.value} scored {v.score}/100 as malicious",
                reversible=True,
            ))

    if alert.host and (enr.any_malicious or tids & (_EXECUTION | {"T1486", "T1071"})):
        actions.append(ContainmentAction(
            id=f"{alert.id}-isolate-{alert.host}",
            kind=ContainmentKind.ISOLATE_HOST,
            target=alert.host,
            rationale="active malicious activity on the host; isolate to stop spread (network isolation is reversible)",
            reversible=True,
        ))

    if alert.user and tids & _CRED_ACCESS:
        actions.append(ContainmentAction(
            id=f"{alert.id}-disable-{alert.user}",
            kind=ContainmentKind.DISABLE_USER,
            target=alert.user,
            rationale="credential-access technique observed; disable the account pending investigation",
            reversible=True,
        ))

    if alert.process and tids & _EXECUTION:
        actions.append(ContainmentAction(
            id=f"{alert.id}-kill-{alert.process}",
            kind=ContainmentKind.KILL_PROCESS,
            target=alert.process,
            rationale=f"malicious execution via {alert.process}",
            reversible=False,
        ))

    return actions
