---
title: "BEC: What the Logs Can Actually Answer"
date: 2026-06-14
source: WRITE
kind: cloud
summary: "What M365 and Entra logs can and can't tell you about a business email compromise."
---

A business email compromise (BEC) looks like an easy job. There's one mailbox, one fake invoice, and a payment that went to the wrong bank account. The client wants to know how the attacker got in, what they read, and whether they still have access. Those are the questions the logs answer worst.

## The first hour

Several logs expire quickly, so collect them before you analyse anything.

| Log | How long it's kept |
|---|---|
| Entra sign-in and audit logs | 7 days on a free tenant, 30 on P1 or P2. Upgrading the licence later doesn't bring old logs back |
| Unified audit log (UAL) | 180 days on Audit (Standard) |
| Message trace | 90 days, searched 10 days at a time |

Pull the whole retention window, starting before the first bad email. A password spray or a consent grant can start days before anyone notices.

Before anyone tidies up, record the inbox rules, forwarding settings, sign-in methods, registered devices and app consents. If someone deletes a rule first, it's gone.

Then disable the account and revoke its sessions. A password reset on its own leaves stolen sessions and app consents working. Access tokens that were already issued can stay valid for around an hour after you revoke, unless the app supports Continuous Access Evaluation (CAE). Also tell the client to call their bank about recalling the payment. That has its own deadline, and nothing in the tenant helps with it.

## How they got in

Ask the user whether they clicked a link, typed a code or accepted a prompt. The answer usually tells you which of these it was:

| Route | What you see |
|---|---|
| Proxy phish (AiTM) | The user typed their password and MFA code into a fake page. The proxy kept the session cookie. Sign-ins come from an unfamiliar IP, often a hosting provider, with MFA already satisfied by a claim in the token |
| Password spray | The user did nothing. One source IP tries many accounts, with failures and then a success |
| Consent phish | The user approved a real Microsoft consent page for the attacker's app. The app then reads mail through Microsoft Graph with its own tokens. No password needed |
| Reused password or stolen token | No lure. A valid account signs in from somewhere new |

A consent phish matters for containment. Resetting the password does nothing to the app's access. You have to revoke the consent and disable the app. If an admin consented, the app's permissions cover the whole tenant, so disable its service principal too.

Once you find the attacker's first sign-in, write down the IP, user agent, app and `SessionId`. The session ID is very useful. In mailbox audit records it often appears as `AppAccessContext.AADSessionId`, and it links those records back to a sign-in, so you can tell the attacker's actions apart from the owner's on the same account. Delegated or impersonated access may not have one. Search the whole tenant for the attacker's IP as well. That's how you find a second victim if there is one.

## What they read

First check that `MailItemsAccessed` was turned on and licensed for the mailbox. If it wasn't, missing records mean nothing.

`MailItemsAccessed` records two kinds of access:

- Bind records list each message by its `InternetMessageId`. You can see exactly which messages were opened.
- Sync records cover a whole folder, and only desktop Outlook for Windows or Mac writes them. Microsoft's guidance is that if a Sync matches the attacker's session, you assume the whole mailbox is exposed.

If a mail client downloaded the mailbox and then went offline, there's no server record of what was read afterwards. Put that in the report in plain words.

`MailItemsAccessed` can also be throttled. If a mailbox generates more than 1,000 of these records in 24 hours, logging stops for that mailbox for 24 hours, and a record with `IsThrottled` set marks when it started. A gap in the log might be a throttled period.

## What they changed

Check these:

- Inbox rules that move or delete mail. `Get-InboxRule -IncludeHidden` shows hidden ones.
- Forwarding. It keeps working after a password reset.
- New MFA methods or devices in the Entra audit log.
- App consents.
- Deleted sent items.

A rule in the mailbox doesn't prove the attacker made it. Match it to the attacker's session, IP or app ID first.

## Writing it up

I grade each finding:

- Confirmed: two independent records agree, like a sign-in whose `SessionId` also appears in mailbox audit.
- Probable: one record, or records with no session link.
- Possible: it fits the facts, but no record supports it.

"No other account was touched" is usually only possible. Retention and audit settings limit what you can see.

The logs can't show:

- That a person read a message. A Bind record only shows it was accessed.
- Reading done offline. Records can also arrive late, or auditing may have been off, so no record doesn't mean no access.
- That the user typed the MFA code. A stolen token carries the MFA claim.
- That the account is clean. Consents and sign-in methods live outside the mailbox.

If a report says "the attacker read 14 emails", the reader should be able to tell whether that's 14 Bind records, or 14 Bind records plus a Sync that could mean the whole mailbox. The same problem comes up with [web app compromises]({{ '/web-app-compromise-reachable-accessed-taken' | relative_url }}).

---

**Sources**

- [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts), Microsoft Learn
- [Search the audit log](https://learn.microsoft.com/en-us/purview/audit-search), Microsoft Learn
- [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), Microsoft Learn
- [Message trace in the new EAC](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac), Microsoft Learn
- [Respond to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account), Microsoft Learn
- [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants), Microsoft Learn
- [Token theft playbook](https://learn.microsoft.com/en-us/security/operations/token-theft-playbook), Microsoft Learn
