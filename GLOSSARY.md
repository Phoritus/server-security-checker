# Server Security Checker

A read-only tool that checks a Linux system and its Docker containers for risky settings and reports what to fix.

## Language

**Check**:
One rule about one risky setting, identified by an ID such as LNX-001.
_Avoid_: Test, scan, control

**Target**:
The one thing a Check is applied to: the current Linux system, or a single container.
_Avoid_: Host (for containers), asset, client

**Result**:
The outcome of one Check on one Target, whatever its status.
_Avoid_: Finding (unless the status is FAIL)

**Finding**:
A Result whose status is FAIL. Twelve Findings always means twelve failed Results.
_Avoid_: Issue, vulnerability, alert

**Severity**:
How serious a Finding would be, from LOW to CRITICAL. It is this project's own judgement, not an official score.
_Avoid_: Score, risk rating, priority

**Skipped**:
The status of a Result whose Check could not reach an answer because permission or data was missing. It is never a pass.
_Avoid_: Passed, not applicable, ignored

**Exposed service**:
A service that accepts connections on all network interfaces of the Target.
_Avoid_: Open port, public service

**Allowed port**:
A port the person running the scan has declared to be exposed on purpose. It is still reported, but does not cause a Finding.
_Avoid_: Ignored port, whitelisted port

**Key-only root login**:
An SSH setup where root can log in with a key but never with a password. It is still a Finding, at LOW.

**Partial search**:
A Check that could read only some of the data it needed. It can prove a Finding, but never a pass.
_Avoid_: Partial pass

**Vulnerable lab**:
The local environment with deliberate problems that a scan is expected to find.

**Hardened lab**:
The same services as the Vulnerable lab with those problems corrected.

**Never-started container**:
A lab container that is created with one dangerous setting so it can be inspected, and is never run.
_Avoid_: Stopped container (which may have run before)
