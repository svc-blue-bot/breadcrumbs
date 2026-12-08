---
title: "What Is the Unknown?"
date: 2026-12-08
source: WRITE
kind: method
summary: "ARTEX, a 1945 maths book, and learning a system fast enough to defend what you say about it."
---

In 1945 George Pólya published *How to Solve It*, a book about tackling maths problems you don't know how to solve. It starts with questions:

> "What is the unknown? What are the data? What is the condition?"

That's pretty good DFIR advice, especially now. ARTEX, an attack framework run by AI agents, tears through environments. Google describes one actor going from the first compromised account to deep system access in about four hours, and in one case 15 minutes. The bigger the environment, the more systems you have to understand to say what happened.

The usual advice is to get ten years of general IT behind you first. That helps, but you'll still hit something you've never seen, with a client waiting. The skill I'd work on is learning it on the spot.

Say there's an Azure Service Bus queue in scope and you've never heard of one. I'd ask:

- What is it, in one sentence?
- Who can get into it, and how?
- What does it log, and was that on?
- What else does it talk to, and what do those systems record?
- What could the attacker do with the access they had?

It holds messages from one app until another collects them. Its log of sends and receives only exists on the Premium tier. If you don't have that, look either side of it. A website order goes onto the queue, and another app writes it to the database. A database row with no matching web request could be a fake message. An order that never reached the database could be one somebody took.

Then you have to defend it. When the client's engineer asks, "How do you know they didn't read the queue?", you can say: "I don't. They had a key that could, and your tier doesn't log reads. Your orders match your database, so I don't see signs of tampering."

You don't need to know the system as well as they do. You need to know the part your finding depends on, and enough about identity, networks and logs to ask the right questions.

A few things that help me:

- Handwrite your notes and draw the system. Every arrow is somewhere to look for evidence.
- Record yourself teaching it, guess what people would ask, then listen back for the vague bits.
- Close the docs and answer your questions [from memory]({{ '/study-loop-for-real-depth' | relative_url }}).
- List what you don't know yet, and cross off anything that wouldn't change a finding.
- Build a small one in a lab and see what it logs.
- Get an LLM to play the client's engineer and pick holes in your explanation. Check what it says against the docs.

---

**Sources**

- George Pólya, *How to Solve It* (1945), via [Wikipedia](https://en.wikipedia.org/wiki/How_to_Solve_It)
- [ARTEX and Friends](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks), Google Threat Intelligence Group and Mandiant
- [Service Bus overview](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-messaging-overview) and [monitoring reference](https://learn.microsoft.com/en-us/azure/service-bus-messaging/monitor-service-bus-reference), Microsoft Learn
