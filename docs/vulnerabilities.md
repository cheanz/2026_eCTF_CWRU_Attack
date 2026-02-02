# eCTF 2026 Vulnerability Research

This directory contains documentation of discovered vulnerabilities and attack methodologies.

## Discovered Vulnerabilities

### Template

```markdown
## Target: [Team ID]
**Severity:** [Critical/High/Medium/Low]
**Date Discovered:** YYYY-MM-DD
**Attack Vector:** [Buffer Overflow / Format String / etc.]

### Description
Brief description of the vulnerability

### Technical Details
- Vulnerable function: `function_name()`
- Location: Address 0xXXXXXXXX
- Root cause: Missing bounds check on input buffer

### Exploitation Steps
1. Step 1
2. Step 2
3. ...

### Payload
```
[hex payload or script]
```

### Mitigation
How this could be fixed

### References
- Related CVEs or techniques
```

## Attack Methodologies

Document general techniques that work across multiple targets.

## Notes

Keep detailed notes on:
- Static analysis findings
- Reverse engineering progress
- Communication protocol details
- Observed behaviors
