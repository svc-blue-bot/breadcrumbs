# Web App Compromise: Reachable, Accessed, Taken

*18 October 2026 · Web · Data access*

If there's one distinction I'd want every web application compromise report to get right, it's this one. Data that was *reachable*, data that was *accessed*, and data that was *taken* are three different claims. They need different evidence, and the gap between them is usually where the client's notification decision lives.

An attacker on the web server hasn't necessarily touched the database, and a query in a log doesn't mean the result left the building. Collapsing all of that into "the attacker had access to customer data" is tempting, especially when you're the one who has been staring at their webshell for three days. But it's a sentence a lawyer will pull apart, and fairly so.

In Australia that distinction also feeds straight into the Notifiable Data Breaches scheme. Whether unauthorised access or disclosure is likely to result in serious harm is the client's call with their lawyers, but they can only make it well if the report is clear about which of the three you can actually show.

## Before any of that: the logs are already rotating

Web jobs have a nasty habit of arriving after the client has "cleaned up". Files deleted, the site restored, a malware scan run, passwords changed. Each of those changed the evidence. So the first job is to copy web, error, application and database logs off the host to read-only media, and to ask the hosting provider in writing to hold the account, backups and logs.

A few things that catch people out on the preserve step:

- **The MySQL general query log is off by default** (including on RDS). If it's off, say so in the report. It's the single most useful source for the "accessed" question, and its absence matters.
- **On AWS, CloudTrail event history only keeps 90 days of management events.** Data events, like S3 object reads, are off by default. The right phrase is "logging not enabled", never "nothing touched".
- **Behind a CDN or load balancer, the origin log shows the proxy's address, not the client's.** You need the edge logs too.

## Getting the entry route right

The script the client found and deleted is usually the last stage, not the way in. Search the whole upload tree for others.

For the entry itself, I want two independent sources to agree. Typically that's an exploit-looking request in the access log and a new file, account or database row created in the same minute. One source on its own is an inference.

The version question matters more than people think. The version installed today proves nothing, because patching follows an incident. You need to show the vulnerable version was present during the window, from package history, changelogs or a backup.

## When the access log lies to you

Access logs record the request line, status, size, user agent and referer. They don't record request bodies, and they don't record most headers. That has a real consequence: a header-based `eval` shell leaves a perfectly boring `GET` in the access log, because the command rides in a header the log never wrote down. If the access log looks clean, grep the webroot for `eval(`, `base64_decode(` and `$_SERVER['HTTP_` before you believe it.

Stacking helps here. Web shells are low-frequency and low-client-count, so sorting URIs by hit count, ascending, brings them to the top. The NSA's `LogCheck` script works on exactly that idea. And when you're looking for shells on disk, the NSA calls diffing production against a clean copy of the application the most effective way to find most of them. In my experience it's also the most boring, which is probably why it gets skipped.

## Reachable

This is the easy one and it's the floor of the claim. What could the web application's database account read? What credentials sat in the config? What could the host reach on the network? If that's all you can show, the report says "reachable", and it says why you can't go further.

## Accessed

Now you need a record of the access itself.

- **The database general query log**, if it was on. A single thread running `SHOW CREATE TABLE` then `SELECT *` across every table, after a `Connect` line, is what a `mysqldump` looks like. It gives you a start time.
- **Application sign-in logs**, if the entry was credential abuse. The accounts with successful sign-ins in the window are the accessed set.

## Taken

This is the hardest claim and the one that needs the most care.

- An extortion email with a sample of records can be checked against the system. Real records suggest the data left.
- Access log bytes per client give you an estimate, not a count.
- A piped transfer like `mysqldump | curl` leaves no file. The access time on the `curl` binary moving at the right moment can be a reasonable inference, but check the mount options first. Under Linux's default `relatime` the access time only updates if it was older than the modified time or more than 24 hours old, and `noatime` turns it off entirely. Even when it lines up, it's not a transfer record.
- NetFlow or a bandwidth graph can corroborate the volume.

For "taken" to be a fact, I want the query evidence *and* the transfer evidence. Without both, it's inference, and the report should say which bits are which.

## What I put in the report

- What each log covers and what it can't show, before any "no evidence of X" statement.
- Reachable, accessed and taken, as separate findings with separate evidence.
- The exfiltration gap, named. A disk image alone can't timestamp an outbound transfer.
- No "contained" while another entry path, server or credential is still open.
- Notification and any attacker contact left to the client and counsel.

It's slower to write it this way. But a lawyer reading "the data was reachable; there is no record it was accessed, because the query log was disabled" knows exactly where they stand. "The attacker had access to the data" leaves them guessing, and guessing is expensive for them.

---

**Sources**

- [Detect and Prevent Web Shell Malware (Mitigating-Web-Shells)](https://github.com/nsacyber/Mitigating-Web-Shells), NSA / ASD
- [Notifiable Data Breaches scheme](https://www.oaic.gov.au/privacy/notifiable-data-breaches), OAIC
- [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), OWASP
- [MySQL General Query Log](https://dev.mysql.com/doc/refman/8.4/en/query-log.html), Oracle
- [Working with CloudTrail event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) and [Logging data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html), AWS
- [Access logs for your Application Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-access-logs.html), AWS
- [Apache Log Files](https://httpd.apache.org/docs/2.4/logs.html) and [ngx_http_log_module](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [T1505.003 Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/), MITRE ATT&CK
