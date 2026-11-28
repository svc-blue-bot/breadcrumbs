---
title: "Corporate Script Kiddies"
date: 2025-12-26
source: WRITE
kind: ai-agents
summary: "LLM-written scripts as an unreviewed change mechanism."
---

Over the last year or two, LLMs have merged into the corporate environment without anyone treating it as a program of work, which it should be. They're built into tools people already use every day, with integrations that turn "I wish I didn't have to do this manually" into "here's a script" before anyone stops to think about what changed.

From a SOC and IR perspective, the bigger shift is that non-technical users are now producing technical outcomes. They're writing PowerShell, Bash, Python, KQL, SPL, Graph API calls and ad-hoc SQL that touch identity, endpoints, mailboxes, cloud resources and shared drives. They're doing it to solve operational pain, not to become developers, and you won't see the change in risk if you only check whether the task got done.

The script runs, the spreadsheet updates, the mailbox gets cleaned up and everyone moves on. It looks like pure productivity. In the background you've created a new kind of change in the environment: fast, hard to review, often undocumented, and sometimes made by people without the experience to sanity-check the failure modes. This isn't a dig at the users. They're trying to be helpful and keep things moving. The risk comes from how easy it now is to turn intent into execution.

## The friction we used to rely on

A lot of corporate security was designed around scripting being specialised, and that specialisation created friction. If someone in Finance wanted to bulk-change permissions, they asked IT. If a team wanted a workflow automated, it went through someone who'd write it, test it, deploy it and support it when it broke. That was slow, but it forced review and ownership. Someone technical put their name on it, and even a quick-and-dirty script usually came with some sense of blast radius and rollback.

Now plenty of people can generate code without being able to evaluate it. They can't tell "correct" from "plausible", and they don't have the scar tissue that makes you ask what happens when this hits a null value, runs twice, or partially succeeds. LLMs are very good at producing scripts that look the right shape, with comments, functions and a nice success message at the end. That's persuasive to anyone who has never had to triage an outage caused by a script that printed "success" while failing halfway through.

The value is real, and that's why this has taken off. Most organisations have a layer of operational work that's tedious and small, but too urgent to wait for proper engineering. LLMs drop straight into that gap. But the speed means people skip the thinking slower work used to force, far more people can now create automation than have been trained to run it safely, and the output looks finished even when the hard parts are missing.

## Where it actually goes wrong

The usual framing is "what if the model hallucinates?" That happens, but in a corporate environment the bigger risk is a script running with real permissions on real systems, by someone trying to be productive who isn't thinking like an engineer or a responder. A few failure modes matter more than whether the code is elegant.

**Blast radius comes down to access.** In IR you learn that impact usually comes down to who had the permissions. A user might mean to disable one account or fix one group, but the script might target a whole OU or "all users where X". If the person running it has broad access, the environment doesn't care what they meant.

**The script becomes a change with no change control.** There's no peer review or test environment, and basically none of the usual change process. That's a normal workflow for getting through the day and a bad one for anything touching identity, permissions or production.

**"It worked once" becomes "this is how we do it".** The script gets reused, shared in Teams and quietly becomes the standard. Six months later an API changes and it breaks, and the person who wrote it has moved teams or never really understood it. You've got an operational dependency with no owner.

**Models optimise for code that runs.** Models aim to give you something that runs. Safety lives in the boring parts (scope limits, dry runs, guardrails on destructive actions, error handling, audit logs, confirmation prompts) and if you don't ask for those, you often don't get them.

There's an attacker angle too. If it becomes normal to paste things into a model and run what comes back, untrusted text in emails, tickets, log snippets or docs can start shaping privileged actions. The result looks like legitimate admin activity, and attribution gets messy when the answer to "why did you run that?" is "the model said it would fix it."

## Judging it by the outcome

Most people judge these automations by whether they worked. If it ran and the task is done, it's a win. That logic falls apart for the same reason [outcome-based thinking falls apart in incident response]({{ '/Outcomes-Write-the-Report' | relative_url }}). A lot of unsafe scripts don't cause immediate pain. They might widen access slightly, disable a check to get things working, or create a dependency nobody realises is critical until its author leaves. A good outcome can just mean nothing else intersected with the risky part this time.

LLMs didn't invent risky operational behaviour. Corporate environments have always been full of shortcuts and "temporary" fixes that become permanent. What LLMs removed is the effort barrier, and that effort barrier was quietly doing a lot of risk management.

A better question than "did it work?" is whether the decision to run it was defensible, given what the person knew and what the environment could tolerate. That framing forces questions about scope, testing, permissions, logging and rollback, and it makes it easier for people to say "I'm not sure about this part" without feeling like they've failed. If we want the productivity without the incident-shaped surprises, LLM-assisted scripting needs to be treated as part of operations rather than a personal shortcut.
