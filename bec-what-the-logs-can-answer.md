---
title: "BEC: What the Logs Can Actually Answer"
date: 2026-06-14
source: WRITE
kind: cloud
summary: "What M365 and Entra logs can and can't tell you about a business email compromise."
---

Business email compromise looks like the simplest job in the queue: one mailbox, one dodgy invoice, a payment that went to the wrong account. I think that's what makes it easy to get wrong. The questions the client cares about most (how did they get in, what did they see, are they still in) are the ones the logs are worst at answering, and every one of them has a clock running before you've finished the scoping call.

So the first hour is about clocks rather than analysis. Entra sign-in and audit logs are the shortest: 7 days on a free tenant, 30 on P1 or P2, and upgrading the licence afterwards recovers nothing. The unified audit log keeps 180 days under Audit (Standard), and it's worth pulling the whole window rather than starting from the first bad email, because a spray or a consent grant can begin days before anyone noticed. Message trace goes back 90 days, 10 days per query. Before anyone starts tidying up, record the inbox rules, forwarding, sign-in methods, registered devices and app consents, because a deleted rule is lost evidence.

Then contain. Disable the account and revoke its sessions. A password reset on its own leaves stolen sessions and app consents alive, which is how "we reset the password" can turn into a second fraudulent payment a week later. And get the client onto the bank about a recall straight away, because that runs on the bank's timeline and nothing in the tenant will help with it.

## Working out what happened

The scoping question that separates the entry routes is simple: did the user click a link, type a code or accept a prompt?

| Route | What it looks like |
|---|---|
| Proxy phish (AiTM) | The user typed a password and code into a page that looked real, and a proxy relayed both and kept the session cookie. You see sign-ins from an unfamiliar, often hosting, IP where MFA shows as satisfied by a claim in the token |
| Password spray | The user did nothing. One source IP, many accounts, failures then a success |
| Consent phish | The user accepted a real Microsoft consent page for an attacker's app. No password or code needed, and the app reads mail through Graph with its own tokens |
| Reused password or stolen token | No lure at all. A valid account signs in from somewhere new |

I'd slow down on the consent phish, honestly, because the password reset everyone did on day one did nothing about the app's access.

Once you have the attacker's first sign-in, note the IP, user agent, app and `SessionId`. The session ID is the most useful field in the case, because it joins mailbox audit records back to the sign-in and lets you separate what the attacker did from what the owner did on the same account at the same time. Searching the whole tenant for the same IP is a good way to find a second victim if there is one.

What they read is the question insurers and lawyers care about most, and it carries the most caveats. `MailItemsAccessed` records two kinds of access. Bind records hold the `InternetMessageId` of each message, so you can list them, starting with the supplier thread. Sync records are written once per folder, and only by desktop Outlook for Windows or Mac. Microsoft's guidance is blunt: if any Sync matches the attacker's context, assume the whole mailbox is exposed. And a client that downloads mail and goes offline leaves no server record of what was read afterwards, which needs to be in the report in plain words rather than buried in a limitations section.

For what they changed to hide and stay, the usual places are inbox rules that move or delete mail from one sender (check hidden rules with `Get-InboxRule -IncludeHidden`), forwarding, which keeps working after a password reset, a new MFA method or device in the Entra audit log, app consents, and deleted sent items. A rule in the mailbox doesn't prove the attacker made it, though. Tie it to their session, IP or app ID first.

## Writing it up

For me the big one is being disciplined about how confident each claim is. Once the story hangs together it's tempting to write everything at the same level of certainty, and it shouldn't be. Confirmed means two independent records agree, like a sign-in with a `SessionId` that matches in mailbox audit. Probable means one record, or records with no session link. Possible means it fits the facts but no record supports it, and "no other account was touched" is rarely better than possible.

It also helps to be upfront about what the logs can't carry. A Bind record proves access to a message, not that a person read it. No record isn't the same as no access, because offline syncs aren't audited, records lag and auditing may have been off. `MailItemsAccessed` can be throttled, pausing logging for that mailbox for 24 hours with records marked `IsThrottled`, so a quiet stretch might just be a throttled one. MFA satisfied in a sign-in doesn't prove the user typed the code, since a stolen token carries the claim. And a clean mailbox today doesn't clear the account, because consents and sign-in methods live outside it.

If the report says "the attacker read 14 emails", the reader should be able to tell whether that's 14 Bind records, or 14 Bind records plus a Sync that means it could be the whole mailbox. A lot of what the client decides next depends on it. The same reachable, accessed and taken distinction comes up again in [web app compromises]({{ '/web-app-compromise-reachable-accessed-taken' | relative_url }}).

---

**Sources**

- [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts), Microsoft Learn
- [Search the audit log](https://learn.microsoft.com/en-us/purview/audit-search), Microsoft Learn
- [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), Microsoft Learn
- [Message trace in the new EAC](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac), Microsoft Learn
- [Respond to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account), Microsoft Learn
- [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants), Microsoft Learn
- [Token theft playbook](https://learn.microsoft.com/en-us/security/operations/token-theft-playbook), Microsoft Learn
