# Palo Alto Firewall AI Agent V17
## Offline SIEM and SOAR simulation
Correlates synthetic SIEM events against exact IPv4/IPv6 indicators and produces advisory human-review actions. No external dependencies.
```text
Synthetic SIEM events + synthetic indicators -> IP normalization -> candidate correlation -> advisory playbook -> external human review
```
Run `python agent.py`; test `python -m unittest discover -s tests -v`.
No live SIEM, SOAR, PAN-OS, threat feed, LLM, authentication, or remediation. No CIDR, temporal correlation, confidence scoring, persistent state, deduplication across events, or policy retrieval. A match is not a confirmed threat. Documentation IP addresses are synthetic. Standalone, not integrated with V16.
