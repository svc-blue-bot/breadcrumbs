# What Your Artefacts Don't Prove

*16 August 2026 · Windows · Method*

Most of the artefact cheat sheets out there tell you what each artefact shows. Prefetch shows execution, ShimCache shows presence, 4624 shows a logon. That's useful when you're learning. It gets dangerous when you're writing a report, because the sentence that gets you into trouble is almost never "this artefact shows X". It's the one that quietly assumes X means Y.

So I started keeping the opposite list. For each artefact, what it *doesn't* prove, which default hides it, and what rolls it over. I read the relevant row before I write a conclusion that leans on that artefact. It's saved me from more than one confident sentence I'd have had to walk back.

Here are the ones that come up the most.

## Execution

**Prefetch shows what ran, never who ran it.** A `.pf` file proves a launch attempt, not a completed run. It keeps up to 8 run times on Windows 8 and later. It's also commonly disabled on servers, so no Prefetch on a server isn't evidence that nothing ran.

**ShimCache doesn't prove execution.** Files can enter it before they ever run, and the timestamp it holds is the file's last-modified time, not a run time. It's also written at shutdown, so a host that hasn't rebooted since the intrusion may have nothing useful on disk. If the box is still live, pull it from memory.

**Amcache tracks programs that executed or were just present.** Presence isn't execution. And `LinkDate` is the PE compile time, which the attacker controls.

The rule I keep coming back to: no single artefact proves execution on its own terms. Stack them. ShimCache order, Amcache hash and path, Prefetch run times, a 4688 command line. When several agree, you can say it ran, and when. When the only thing you have is a presence artefact like ShimCache or Amcache, you can say it was there, and that's it.

## Logons

**A 4624 logs on the destination host.** It tells you a logon happened there. It doesn't reliably tell you where it came from. The workstation name is supplied by the client, the source IP is often blank, `-` or `127.0.0.1` for local logons, and Kerberos logons often lack a workstation name entirely. To prove the source you need evidence from the source host itself: a 4648 if explicit credentials were used, plus its own process and network artefacts.

**Entra ID sign-ins leave no 4624 on a domain controller.** An Entra-joined laptop logs its own local logon, but if the attacker came in through the cloud, the DC has nothing to say about it.

**Process creation auditing (4688) and its command line are two separate policies, and both are off by default.** Before you say "there's no evidence the attacker ran X", check whether the host was ever going to record it.

## Logs that were cleared, and logs that weren't

A 1102 tells you someone cleared the Security log. Selective record deletion leaves no 1102 at all. EvtxECmd flags those records as `HiddenRecord`, and gaps in the EventRecordID sequence give it away too. So "no 1102" isn't "no tampering".

## PowerShell

Script block logging (4104) is great when it's there. A version 2 engine sidesteps it, so check `EngineVersion` in events 400 and 403. PSReadLine history survives log clearing, but it only covers the interactive console. Newer PSReadLine versions (2.2 and later) also skip lines containing words like `password` and `token`, while the version that ships with Windows PowerShell 5.1 doesn't. Check which one the host had before you read anything into a missing line. Either way, an empty history file tells you less than it looks like it does.

## NTFS

**$SI earlier than $FN suggests timestomping**, because the API only changes $SI. But archive tools set past times by design, and a timestomp followed by a rename defeats the check. Treat it as a lead.

**$J is often the only proof a file existed.** It survives deletion and MFT entry reuse. It's also small, around 32 MB by default, so it rolls. Collect it early.

**No shadow copies is a lead, not a dead end.** Attackers delete them (`vssadmin delete shadows /all /quiet`), and client Windows machines often have few or none to begin with. Either way it's worth a line in the timeline.

## Memory

`pslist` misses unlinked processes. `psscan` finds terminated ones too, so a psscan-only hit may already be dead. `malfind` misses classic `CreateRemoteThread` plus `LoadLibrary` injection, because the injected DLL is file-backed and looks like any other loaded module, and JIT engines throw false positives. Use the plugins, just know what each one skips.

## The one rule underneath all of it

If a report says "no evidence of X", it should be able to name the default, rollover or version that explains why there might not be any. Process auditing was off. The log rolled in six hours. The host was never rebooted, so ShimCache never got written. If you can't name the reason, the sentence is doing more work than the evidence is.

I'll be honest, keeping this list has made some of my findings sound less impressive. That's sort of the point. A finding that says exactly what the artefact supports is much easier to stand behind when someone pushes on it than one that sounded great in the first draft.

---

**Sources**

- [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) and [Windows Forensic Analysis poster](https://www.sans.org/posters/windows-forensic-analysis/), SANS
- [A Prescription for Windows Prefetch Analysis](https://www.sans.org/blog/a-prescription-for-windows-prefetch-analysis), SANS
- [Caching Out: The Value of Shimcache for Investigators](https://cloud.google.com/blog/topics/threat-intelligence/caching-out-the-val/), Mandiant
- [Evidence of Execution](https://docs.velociraptor.app/docs/forensic/evidence_of_execution/) and [NTFS Analysis](https://docs.velociraptor.app/docs/forensic/filesystem/ntfs/), Velociraptor
- [EvtxECmd](https://github.com/EricZimmerman/evtx), [MFTECmd](https://github.com/EricZimmerman/MFTECmd) and [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser), Eric Zimmerman
- [Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) and [about_PSReadLine](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline), Microsoft Learn
