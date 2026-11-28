---
title: "Corporate Script Kiddies"
date: 2025-12-26
source: WRITE
kind: ai-agents
summary: "LLM-written scripts as an unreviewed change mechanism."
---

LLMs have spread through corporate environments over the last year or two, mostly without anyone treating it as a project. They're built into tools people already use, and they can turn "I wish I didn't have to do this by hand" into a working script in a few minutes.

From a SOC and IR point of view, the big change is that non-technical staff now write technical changes. People in finance and operations are writing PowerShell, Python, KQL, Graph API calls and SQL that touch identity, endpoints, mailboxes and shared drives. They're doing it to get their work done. If you only check whether the task got done, you won't see the new risk.

The script works and nobody looks at it again. But it's an unreviewed change to the environment, and the person who made it may not know how it can fail. I don't blame the users for this. They're trying to help. The risk comes from how easy it is now to go from an idea to running code.

## The friction we used to rely on

Corporate security grew up around the idea that scripting was a specialist skill. If someone in finance wanted to change permissions in bulk, they asked IT. Someone technical wrote the script, tested it and supported it. That was slow, but it meant someone reviewed the change and owned it.

Now plenty of people can generate code they can't evaluate. They can't tell correct code from code that only looks correct. They haven't been burned by a script that hit a null value, ran twice, or half-finished. LLMs produce scripts that look professional, with comments, functions and a "success" message at the end. That's convincing if you've never cleaned up after a script that printed "success" and then failed halfway through.

People use these tools because they save real time. Most organisations have a pile of small, repetitive, urgent work that nobody will ever fund an engineer for, and LLMs fill that gap. The trouble is the speed. People skip the thinking that slower work used to force, and far more people can now create automation than have been trained to run it safely.

## Where it goes wrong

In an investigation, this shows up as PowerShell 4104 script blocks on a finance user's laptop, Graph API calls from an app a user registered themselves, or a burst of bulk changes in the Entra audit log from an account that doesn't normally make them.

The bigger risk in a company is a script running with real permissions on real systems, run by someone who isn't thinking about what could go wrong. Some failure modes matter more than whether the code is good:

- Blast radius comes down to access. A user might mean to disable one account, but the script targets a whole OU or "all users where X". If they have broad permissions, it runs anyway.
- There's no change control. No peer review, no test environment and no logging. That's fine for getting through the day and bad for anything touching identity or production.
- One-off scripts become standard practice. Someone shares the script in Teams, it becomes the usual way to do the job, and six months later an API changes and it breaks. The person who wrote it has moved teams or never understood it.
- Models aim for code that runs. Scope limits, dry runs, error handling, audit logs and confirmation prompts often aren't there unless you ask for them.

Attackers can use this too. If staff get used to pasting text into a model and running what comes back, then text in an email, ticket or log snippet can start shaping privileged actions. The result looks like normal admin activity, and attribution gets messy when the answer to "why did you run that?" is "the model said it would fix it."

## Judging it by the outcome

Most people judge these scripts by whether they worked. That has the same problem as [judging incident calls by outcome]({{ '/Outcomes-Write-the-Report' | relative_url }}). Plenty of unsafe scripts don't break anything straight away. They widen access a little, or switch off a check to get things working, or create a dependency nobody notices until the author leaves. A good outcome might just mean nothing went wrong this time.

Companies have always had temporary fixes that became permanent. The difference is that writing a script used to take effort, and that effort meant fewer risky scripts got written.

A better question than "did it work?" is whether running it was a reasonable decision, given what the person knew and what the environment could tolerate. Asking that gets you to scope, testing and rollback, and it makes it easier for people to say "I'm not sure about this part" without feeling like they've failed.
