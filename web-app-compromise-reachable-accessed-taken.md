---
title: "Web App Compromise: Reachable, Accessed, Taken"
date: 2026-10-18
source: WRITE
kind: web
summary: "Separating data that was reachable, accessed and taken in a web app compromise."
---

The distinction I most want a web application compromise report to get right is between data that was reachable, data that was accessed and data that was taken. They're three different claims that need different evidence, and the gap between them is usually where the client's notification decision sits. An attacker on the web server hasn't necessarily touched the database, and a query in a log doesn't mean the result left the building. Collapsing it all into "the attacker had access to customer data" is tempting when you've been staring at their webshell for three days, but a lawyer will pull that sentence apart, and fairly so.

In Australia it also feeds straight into the Notifiable Data Breaches scheme. Whether unauthorised access or disclosure is likely to result in serious harm is the client's call with their lawyers, and they can only make it well if the report is clear about which of the three you can actually show.

Web jobs also tend to arrive after the client has cleaned up: files deleted, the site restored, a malware scan run, passwords changed, each of which changed the evidence. So the first job is copying web, error, application and database logs off the host to read-only media, and asking the hosting provider in writing to hold the account, backups and logs. Two things catch people out here. The MySQL general query log is off by default (including on RDS), and if it was off the report needs to say so, because it's the most useful source for the "accessed" question. And on AWS, CloudTrail event history keeps only 90 days of management events, with data events like S3 object reads off by default, so the right phrase is "logging not enabled", never "nothing touched". Behind a CDN or load balancer, the origin log shows the proxy's address rather than the client's, so you need the edge logs too.

## Getting the entry route right

The script the client found and deleted is usually the last stage, not the way in, so search the whole upload tree for others. For the entry itself I want two independent sources to agree, typically an exploit-looking request in the access log and a new file, account or database row created in the same minute. One source on its own is an inference. You also need to show the vulnerable version was present during the window, from package history, changelogs or a backup, because the version installed today proves nothing when patching follows an incident.

Access logs record the request line, status, size, user agent and referer, but not request bodies or most headers. A header-based `eval` shell leaves a perfectly boring `GET` in the access log because the command rides in a header that was never written down, so if the log looks clean, grep the webroot for `eval(`, `base64_decode(` and `$_SERVER['HTTP_` before you believe it. Stacking helps too: web shells are low-frequency and low-client-count, so sorting URIs by hit count ascending brings them to the top, which is the idea behind the NSA's `LogCheck` script. The NSA also calls diffing production against a clean copy of the application the most effective way to find most web shells on disk. In my experience it's also the most boring, which is probably why it gets skipped.

## Reachable, accessed, taken

Reachable is the floor of the claim. What could the application's database account read, what credentials sat in the config, and what could the host reach on the network? If that's all you can show, the report says "reachable" and explains why it can't go further.

Accessed needs a record of the access itself. If the MySQL general query log was on, a single thread running `SHOW CREATE TABLE` then `SELECT *` across every table after a `Connect` line is what a `mysqldump` looks like, and it gives you a start time. If the entry was credential abuse, the accounts with successful sign-ins in the window are the accessed set.

Taken is the hardest. An extortion email with sample records can be checked against the system, and real records suggest the data left. Access log bytes per client give an estimate rather than a count. A piped transfer like `mysqldump | curl` leaves no file, and the access time on the `curl` binary moving at the right moment can be a reasonable inference, but check the mount options first: under Linux's default `relatime` the access time only updates if it was older than the modified time or more than 24 hours old, and `noatime` turns it off entirely. Even when it lines up, it's not a transfer record. NetFlow or a bandwidth graph can back up the volume. For "taken" to be a fact I want the query evidence and the transfer evidence together, and without both the report should say which parts are inference.

In the write-up, that means saying what each log covers before any "no evidence of X" statement (the same habit as [knowing what your artefacts don't prove]({{ '/what-your-artefacts-dont-prove' | relative_url }})), keeping reachable, accessed and taken as separate findings, naming the exfiltration gap (a disk image alone can't timestamp an outbound transfer), not calling it contained while another entry path or credential is still open, and leaving notification and attacker contact to the client and counsel. It takes longer to write, but a lawyer can actually work with "the data was reachable; there's no record it was accessed because the query log was disabled". They can't do much with "the attacker had access to the data".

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
