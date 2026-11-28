---
title: "What Your Artefacts Don't Prove"
date: 2026-08-16
source: WRITE
kind: windows
summary: "The limits of common Windows artefacts, and the sentences they can't support."
---

Most artefact cheat sheets tell you what each artefact shows: Prefetch shows execution, ShimCache shows presence, 4624 shows a logon. That's useful when you're learning. It gets dangerous when you're writing a report, because the sentence that gets you into trouble is usually the one where you've quietly assumed X means Y.

So I started keeping the opposite list: for each artefact, what it doesn't prove, which default hides it and what rolls it over. I read the relevant row before I write a conclusion that leans on that artefact.

Execution is where most of the overreach happens. Prefetch shows what ran but never who ran it, and a `.pf` file proves a launch attempt rather than a completed run. It keeps up to 8 run times on Windows 8 and later, and it's often disabled on servers, so no Prefetch on a server tells you very little. ShimCache doesn't prove execution at all. Files can enter it before they run, its timestamp is the file's last-modified time rather than a run time, and it's written at shutdown, so a host that hasn't rebooted since the intrusion may have nothing useful on disk (pull it from memory instead). Amcache tracks programs that ran or were just present, and its `LinkDate` is the PE compile time, which the attacker controls.

No single artefact proves execution on its own, so stack them: ShimCache order, Amcache hash and path, Prefetch run times, a 4688 command line. When several agree you can say it ran, and when. If all you have is a presence artefact like ShimCache or Amcache, you can say it was there and nothing more.

Logons have a similar trap. A 4624 is written on the destination host and tells you a logon happened there, but not reliably where it came from. The workstation name is supplied by the client, the source IP is often blank, `-` or `127.0.0.1` for local logons, and Kerberos logons often have no workstation name at all. Proving the source needs evidence from the source host itself: a 4648 if explicit credentials were used, plus its own process and network artefacts. Entra ID sign-ins also leave no 4624 on a domain controller. An Entra-joined laptop logs its own local logon, but if the attacker came in through the cloud, the DC has nothing to say about it. And process creation auditing (4688) and its command line are two separate policies that are both off by default, so check whether the host was ever going to record what you're looking for before you write "no evidence".

Cleared logs need the same care. A 1102 tells you someone cleared the Security log, but selective record deletion leaves no 1102 at all. EvtxECmd flags those records as `HiddenRecord`, and gaps in the EventRecordID sequence give it away, so "no 1102" doesn't mean "no tampering". PowerShell script block logging (4104) is great when it's there, but a version 2 engine sidesteps it, so check `EngineVersion` in events 400 and 403. PSReadLine history survives log clearing, but it only covers the interactive console, and PSReadLine 2.2 and later skip lines containing words like `password` and `token` while the version that ships with Windows PowerShell 5.1 doesn't. So I wouldn't read much into an empty history file.

On NTFS, $SI earlier than $FN suggests timestomping because the API only changes $SI, but archive tools set past times by design and a timestomp followed by a rename defeats the check, so treat it as a lead. $J is often the only proof a file existed, since it survives deletion and MFT entry reuse, but at around 32 MB by default it rolls quickly. Missing shadow copies are worth noting too. Attackers delete them with `vssadmin delete shadows /all /quiet`, though client Windows machines often have few or none to begin with.

Memory plugins have their own blind spots. `pslist` misses unlinked processes, and `psscan` also finds terminated ones, so a psscan-only hit may already be dead. `malfind` misses classic `CreateRemoteThread` plus `LoadLibrary` injection, because the injected DLL is file-backed and looks like any other loaded module, and JIT engines throw false positives. They're still worth running, as long as you know what each one misses.

If a report says "no evidence of X", it should be able to name the default, rollover or version that explains why there might not be any: process auditing was off, the log rolled in six hours, the host was never rebooted so ShimCache was never written. If you can't name a reason, the sentence is claiming more than the evidence supports. Keeping this list has made some of my findings sound less impressive, and they're much easier to stand behind when someone pushes on them. The same thinking applies to [what M365 logs can tell you in a BEC]({{ '/bec-what-the-logs-can-answer' | relative_url }}).

---

**Sources**

- [Hunt Evil poster](https://www.sans.org/posters/hunt-evil/) and [Windows Forensic Analysis poster](https://www.sans.org/posters/windows-forensic-analysis/), SANS
- [A Prescription for Windows Prefetch Analysis](https://www.sans.org/blog/a-prescription-for-windows-prefetch-analysis), SANS
- [Caching Out: The Value of Shimcache for Investigators](https://cloud.google.com/blog/topics/threat-intelligence/caching-out-the-val/), Mandiant
- [Evidence of Execution](https://docs.velociraptor.app/docs/forensic/evidence_of_execution/) and [NTFS Analysis](https://docs.velociraptor.app/docs/forensic/filesystem/ntfs/), Velociraptor
- [EvtxECmd](https://github.com/EricZimmerman/evtx), [MFTECmd](https://github.com/EricZimmerman/MFTECmd) and [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser), Eric Zimmerman
- [Command line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing) and [about_PSReadLine](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline), Microsoft Learn
