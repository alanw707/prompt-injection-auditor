# Prompt Injection Auditor (MVP)

A lightweight scanner to detect prompt-injection patterns in web content **before** passing that content into agents.

## Why now
Recent security signals point to a growing prompt-injection + agent abuse problem:
- The Verge: "AI security nightmare" prompt injection attacks in coding assistants
- Ars: OpenClaw security concerns driving platform restrictions
- Ongoing community incidents around credential leakage and unsafe tool actions

## What it does
- Audits URL content (live fetch) or pasted text
- Flags instruction-overrides, secret-exfil requests, tool-abuse hints, obfuscation, invisible unicode
- Outputs risk score + findings + hardening checklist

## Run
```bash
cd /home/node/clawd/projects/daily-mvp/2026-02-20-prompt-injection-auditor
PORT=3031 npm start
```
