# BEC: What the Logs Can Actually Answer

*14 June 2026 · Cloud · Business email compromise*

Business email compromise looks like the simplest job in the queue. One mailbox, one dodgy invoice, a payment that went to the wrong account. I think that's exactly what makes it easy to get wrong, because the questions the client cares about most are the ones the logs are worst at answering. And when a job feels routine, have you ever noticed how quickly you stop questioning what each record can actually carry?

The client usually wants three things. How did they get in, what did they see, and are they still in? Everything else hangs off those, and every one of them has a clock running on it before you've even had the scoping call.

## The first hour is about clocks

The temptation is to start digging straight away. Don't. Pull the evidence that disappears first, then contain, then dig.

- **Entra sign-in and audit logs** are the shortest clock. Free tenants keep 7 days, P1 and P2 keep 30. Upgrading the licence after the fact recovers nothing.
- **The unified audit log** keeps 180 days under Audit (Standard). Pull the whole retention window, not from the first bad email. A spray or a consent grant can start days before anyone noticed anything.
- **Message trace** goes back 90 days, but only 10 days per query.
- **Record the mailbox state** (inbox rules, forwarding, sign-in methods, registered devices, app consents) before anyone removes them. A deleted rule is lost evidence.

Then contain. Disable the account and revoke its sessions. A password reset on its own leaves stolen sessions and app consents alive, which is how "we reset the password" can turn into a second fraudulent payment a week later.

And tell the client to call the bank about a recall now. That clock runs on the bank's timeline, and nothing in the tenant will help with it.

## Q1. How did they get in?

The scoping call question that separates the routes is simple: did the user click a link, type a code or accept a prompt?

| Route | What it looks like |
|---|---|
| Proxy phish (AiTM) | The user typed a password and code into a page that looked real. A proxy relayed both and kept the session cookie. You see sign-ins from an unfamiliar, often hosting, IP where MFA shows as satisfied by a claim in the token |
| Password spray | The user did nothing. One source IP, many accounts, failures then one success |
| Consent phish | The user accepted a real Microsoft consent page for an attacker's app. No password or code needed. The app reads mail through Graph with its own tokens |
| Reused password or stolen token | No lure at all. A valid account signs in from somewhere new |

Worth sitting with that third one. If it was a consent phish, the password reset everyone did on day one did nothing about the app's access.

## Q2. When did access start?

Find the attacker's first sign-in and write down the IP, user agent, app and `SessionId`. That session ID is the most useful field in the whole case. It joins the mailbox audit records back to the sign-in, which is how you separate what the attacker did from what the owner did on the same account at the same time.

Then search the whole tenant for that IP. If there's a second victim, that's a good way to find them.

## Q3. What did they read?

This is the question insurers and lawyers care about most, and it's the one with the most caveats.

`MailItemsAccessed` records two kinds of access:

- **Bind** records hold the `InternetMessageId` of each message accessed. You can list them. Check the supplier thread first.
- **Sync** records are written once per folder, and only by desktop Outlook for Windows or Mac. If a Sync sits in the attacker's context, the attacker downloaded that folder. You can't see which items they opened, so you treat every item in it as exposed.

Microsoft's guidance is blunt about the Sync case: if any Sync matches the attacker's context, assume the whole mailbox is exposed.

And the uncomfortable one: a client that downloads mail and goes offline leaves no server record of what was read afterwards. That needs to be in the report, in plain words, rather than buried in a limitations section nobody reads.

## Q4. What did they change to hide and to stay?

The usual suspects:

- Inbox rules that move, mark as read or delete mail from one sender or keyword. Check hidden rules too (`Get-InboxRule -IncludeHidden`).
- Forwarding (`ForwardingAddress`, `ForwardingSmtpAddress`). It keeps working after a password reset.
- A new MFA method or registered device in the Entra audit log.
- An app consent. Token access that survives a password reset.
- Deleted sent items, to hide the fraudulent email from the owner.

A rule in the mailbox doesn't prove the attacker made it. Tie it to the attacker's session, IP or app ID before you write it up as theirs.

## Grading what you found

This is the part I think matters most: being disciplined about how confident each claim actually is. We're human, so once the story hangs together it's tempting to write it all at the same level of certainty. It shouldn't be.

- **Confirmed:** two independent records agree. A sign-in with a `SessionId` that matches in mailbox audit.
- **Probable:** one record, or records with no session link. A live inbox rule with no event tying it to the attacker.
- **Possible:** it fits the facts, but no record supports it.

"No other account was touched" is almost never better than possible. Retention and audit state limit it, and the report should say so.

## What the logs won't tell you

- A Bind record proves access to a message. It doesn't prove a person read it.
- No record is not no access. Offline syncs aren't audited, records lag, and auditing may have been off.
- MFA satisfied in a sign-in doesn't prove the user typed the code. A stolen token carries the claim.
- A clean mailbox today doesn't clear the account. Consents and sign-in methods live outside the mailbox.
- `MailItemsAccessed` can be throttled. When a mailbox generates too many records, logging for it pauses for 24 hours and the records are marked `IsThrottled`. A quiet stretch may just be a throttled one.

If the report says "the attacker read 14 emails", the reader should be able to tell whether that's 14 Bind records, or 14 Bind records plus a Sync that means it could be the whole mailbox. That one sentence is where most of the client's decisions get made.

---

**Sources**

- [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts), Microsoft Learn
- [Search the audit log](https://learn.microsoft.com/en-us/purview/audit-search), Microsoft Learn
- [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), Microsoft Learn
- [Message trace in the new EAC](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac), Microsoft Learn
- [Respond to a compromised email account](https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account), Microsoft Learn
- [Detect and remediate illicit consent grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants), Microsoft Learn
- [Token theft playbook](https://learn.microsoft.com/en-us/security/operations/token-theft-playbook), Microsoft Learn
