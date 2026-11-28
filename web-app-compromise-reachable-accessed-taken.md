---
title: "Web App Compromise: Reachable, Accessed, Taken"
date: 2026-10-18
source: WRITE
kind: web
summary: "Separating data that was reachable, accessed and taken in a web app compromise."
---

In a web application compromise, I try to keep three claims separate:

1. Reachable: the attacker could have got to the data.
2. Accessed: there's a record of the data being read.
3. Taken: there's evidence the data left.

Each needs different evidence. An attacker on the web server may never have touched the database. A query in a log doesn't mean the results left the network. "The attacker had access to customer data" blurs all three, and a lawyer will ask which one you mean.

In Australia this feeds into the Notifiable Data Breaches scheme. The client and their lawyers decide whether the breach is likely to cause serious harm, and they need to know which of the three you can show.

## Preserve first

Web jobs often arrive after the client has cleaned up. They've deleted files, restored the site, run a malware scan or changed passwords, and each of those changed the evidence. Copy the web, error, application and database logs off the host to read-only storage. Ask the hosting provider in writing to keep the account, backups and logs.

Some logs you might expect aren't there by default:

- The MySQL general query log is off by default, including on RDS. If it was off, say so in the report. It's the best source for "accessed". The binary log won't help here, because it only records writes.
- AWS CloudTrail event history keeps 90 days of management events. Data events, like S3 object reads, are off by default. Write "data event logging wasn't enabled", not "nothing was touched".
- Behind a CDN or load balancer, the origin server's log shows the proxy's IP address. You need the edge logs, or an `X-Forwarded-For` field if the origin logged one, to get the real client IP.

## The entry route

The script the client found and deleted is usually the attacker's last step. Search the whole upload directory for others.

I want two independent sources for the entry route. Usually that's an exploit-looking request in the access log, and a new file, account or database row created in the same minute. With only one source, it's an inference.

You also need to show the vulnerable version was installed at the time, from package history, changelogs or a backup. The version installed now proves nothing, because the client probably patched after the incident.

In the usual combined format, access logs record the request line, status code, size, user agent and referer. They don't record request bodies or most headers. A web shell that reads its commands from a header leaves a plain `GET` in the access log. If the log looks clean, search the webroot for `eval(`, `base64_decode(` and `$_SERVER['HTTP_`.

Web shells get few requests from few clients. Sorting URIs by hit count, lowest first, brings them to the top. The NSA's `LogCheck` script does this. The NSA also says that comparing the production files with a clean copy of the application is the most effective way to find most web shells.

## Reachable

Work out what the application's database account could read, which credentials were in its config files, and which other systems the host could reach. If that's all you can show, the report says "reachable" and explains why it can't say more.

## Accessed

This needs a record of the access. If the MySQL general query log was on, a `mysqldump` looks like one thread running `SHOW CREATE TABLE` and then `SELECT *` on every table, after a `Connect` line. That gives you a start time. If the attacker used stolen credentials, the accounts with successful sign-ins during the attack are the accessed set.

## Taken

This is the hardest to show.

- An extortion email with sample records can be checked against the database. If the records are real, the data probably left.
- Bytes sent per client in the access log give an estimate.
- A piped transfer like `mysqldump | curl` leaves no file. The access time on the `curl` binary may line up with the transfer. Check the mount options first. With Linux's default `relatime`, the access time only updates if it was older than the modify or change time, or more than 24 hours old. With `noatime` it never updates. Even if it lines up, it's an inference.
- NetFlow or the hosting provider's bandwidth graph can back up the volume.

I only call data "taken" when I have the query evidence and the transfer evidence together. Otherwise the report says which parts are inferred.

## The report

Before any "no evidence of X" statement, say what each log covers. Keep reachable, accessed and taken as separate findings. Name the gaps: a disk image on its own can't timestamp an outbound transfer. Don't call the incident contained while another entry path or credential is still open. It's the same habit as [checking what your artefacts don't prove]({{ '/what-your-artefacts-dont-prove' | relative_url }}).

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
