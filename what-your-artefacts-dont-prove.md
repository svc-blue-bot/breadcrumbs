---
title: "What Your Artefacts Don't Prove"
date: 2026-08-16
source: WRITE
kind: windows
summary: "The limits of common Windows artefacts, and the sentences they can't support."
---

Most artefact cheat sheets list what each artefact shows. That's useful while you're learning. In a report, the risky sentence is the one where you've assumed more than the artefact shows.

So I keep the opposite list: what each artefact doesn't prove, which default setting hides it, and when it gets overwritten. I check it before I write a finding that depends on one artefact. These are the entries I use most.

## Execution

A Prefetch `.pf` file shows that something tried to run a program. It doesn't show who ran it, or that the run finished. It keeps up to 8 run times on Windows 8 and later. It's often turned off on servers, so a server with no Prefetch tells you very little.

ShimCache doesn't prove execution. A file can appear in it without running. The timestamp is the file's last-modified time. Windows writes ShimCache to disk at shutdown, so if the host hasn't rebooted since the intrusion, the copy on disk may be useless. Pull it from memory instead.

Amcache records programs that ran and programs that were only present. Its `LinkDate` field is the compile time from the PE header, and the attacker controls that.

Each artefact covers part of the picture. Prefetch shows a run was attempted and when, a 4688 shows the command line and the account, Amcache gives a hash and path, and ShimCache only shows the file was there. If several line up, I'll say it ran. If all I have is ShimCache or Amcache, I'll only say the file was present.

## Logons

A 4624 is written on the destination host. It shows a logon happened there. It doesn't reliably show where the logon came from. The client supplies the workstation name, the source IP is often blank, `-` or `127.0.0.1` for local logons, and Kerberos logons often have no workstation name. To prove the source, you need evidence from the source host: a 4648 if explicit credentials were used, plus its process and network artefacts. For Kerberos logons, the 4768 and 4769 events on the domain controller record the client IP, which is often the easiest place to start.

Entra ID sign-ins don't create a 4624 on a domain controller. An Entra-joined laptop logs its own local logon, but a cloud sign-in leaves nothing on the DC.

Process creation auditing (4688) and command-line logging are two separate settings, and both are off by default. Check whether the host could have logged something before you write "no evidence of" it.

## Cleared logs and PowerShell

Event 1102 means someone cleared the Security log (event 104 does the same for the System log and others). Deleting individual records doesn't create a 1102. EvtxECmd flags those records as `HiddenRecord`, and you can also look for gaps in the EventRecordID numbers.

PowerShell script block logging (event 4104) misses anything run through the version 2 engine. Events 400 and 403 show the `EngineVersion`. PSReadLine history survives log clearing, but it only covers the interactive console. PSReadLine 2.2 and later also skip lines containing words like `password` and `token`. The version that ships with Windows PowerShell 5.1 doesn't. Find out which version the host had before reading anything into a missing line.

## NTFS

If the $SI timestamps are earlier than the $FN timestamps, that suggests timestomping, because normal API calls only change $SI. Archive tools also set old timestamps on purpose, and an attacker who timestomps and then renames the file defeats the check. Treat it as a lead.

The $J journal often proves a file existed after the file is gone. It's around 32 MB by default, so it rolls over quickly. Collect it early.

Missing shadow copies are worth a note in the timeline. Attackers delete them with `vssadmin delete shadows /all /quiet`. Many client Windows machines have few or none anyway.

## Memory

`pslist` misses unlinked processes. `psscan` also finds terminated processes, so a process that only shows up in psscan may already be dead. `malfind` misses classic `CreateRemoteThread` plus `LoadLibrary` injection, because the injected DLL is backed by a file on disk and looks like any other module. JIT engines cause false positives in malfind.

## "No evidence of"

When I write "no evidence of X", I try to name the reason there might be no evidence: auditing was off, the log rolled over after six hours, the host never rebooted so ShimCache was never written. If I can't name one, I rewrite the sentence. The same approach works for [M365 logs in a BEC]({{ '/bec-what-the-logs-can-answer' | relative_url }}).

---

**Sources**

- [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) and [Windows Forensic Analysis poster](https://www.sans.org/posters/windows-forensic-analysis/), SANS
- [A Prescription for Windows Prefetch Analysis](https://www.sans.org/blog/a-prescription-for-windows-prefetch-analysis), SANS
- [Caching Out: The Value of Shimcache for Investigators](https://cloud.google.com/blog/topics/threat-intelligence/caching-out-the-val/), Mandiant
- [Evidence of Execution](https://docs.velociraptor.app/docs/forensic/evidence_of_execution/) and [NTFS Analysis](https://docs.velociraptor.app/docs/forensic/filesystem/ntfs/), Velociraptor
- [EvtxECmd](https://github.com/EricZimmerman/evtx), [MFTECmd](https://github.com/EricZimmerman/MFTECmd) and [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser), Eric Zimmerman
- [Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) and [about_PSReadLine](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline), Microsoft Learn
