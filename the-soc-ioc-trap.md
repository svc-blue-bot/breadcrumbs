---
title: "The SOC IOC Trap in Big Incidents (Like Ransomware)"
date: 2025-12-27
source: WRITE
kind: ransomware
summary: "Why finishing every IOC thread slows you down in a ransomware response."
---

SOC work teaches you to finish what you start. When you see something odd, you chase it until you can say what it is, how it got there, what else it touched and whether it matters. Most of the time that's a good habit. It stops you writing "looks bad" and moving on.

In a ransomware response the same habit can slow you down a lot.

In a SOC, the "incident" is usually small, like a single phishing click and some noise afterwards. You investigate, escalate or close, write it up and move on. Finishing the thread is the job. Over time you start to believe that if you explain the most suspicious indicator properly, the rest of the incident will make sense.

Ransomware doesn't work like that. It's usually several things happening at once. Some obviously malicious things aren't the priority, and something that looks minor turns out to be the key pivot. Old, unrelated infections show up and look exciting. The environment was usually messy before the attacker arrived, with old admin scripts and broken scheduled tasks that look suspicious until you check them.

So you find an IOC that feels important and chase it properly. You search every log source, look for first seen and widen the scope to every host that touched it. It feels like progress, because you're producing real evidence. It can also take three hours you don't have.

You can do excellent IOC work and still spend your time in the wrong place. What matters early in ransomware is whether you've contained lateral movement, cut off the access paths that matter, and found the accounts and footholds the attacker is using. In a SOC the question is "what is this?" In ransomware the better question is "what does this change?" If the answer is "nothing about containment, risk or attacker access", the thread can wait.

## What I do instead

I work in short loops. I follow a lead until it stops giving me anything useful, form a working explanation, check it against other sources, and come back to the lead later. It's less satisfying than finishing a thread, but it's a better use of time while the attacker is still active.

MITRE ATT&CK helps here as a checklist of what moves the incident forward. If I've spent hours on one IOC and I still don't know about access, lateral movement, credential theft, persistence and where the attacker is now, I'm probably working on the wrong thing.

"But what if that IOC was the key?" It might be. That's why it's hard to let go. You can picture someone in the post-incident review asking why you didn't chase it. But time on one thread is time away from containment.

I don't drop the IOC completely. I take it in passes. The first pass is about what it connects to: hosts, users, time window, execution context, and anything that backs it up. Then I move on. When I come back, I know more, and I can ask sharper questions. Does it only appear on hosts that later show lateral movement? Is it tied to the same credentials? Did it happen before the first confirmed remote service use, or after?

I still have the SOC habit of wanting to finish everything. When I park a thread now, I write it in the case notes with the time and the reason, so it's easy to pick up later. [Judging that call by the decision, not the outcome]({{ '/Outcomes-Write-the-Report' | relative_url }}) helps.
