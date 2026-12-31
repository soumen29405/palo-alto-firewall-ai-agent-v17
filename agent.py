"""Offline SIEM correlation and advisory SOAR playbook simulation."""
import ipaddress,json

def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError,TypeError):
        return None

def correlate(events, indicators):
    if not isinstance(events,list) or not isinstance(indicators,list):
        raise ValueError("expected arrays")
    if len(events)>1000 or len(indicators)>1000:
        raise ValueError("input limit exceeded")
    iocs={v for x in indicators if isinstance(x,dict) and (v:=ip(x.get("ip")))}
    findings=[]
    for e in events:
        if not isinstance(e,dict) or not isinstance(e.get("id"),str):
            continue
        matched=sorted({v for field in ("source","destination") if (v:=ip(e.get(field))) in iocs})
        if matched:
            findings.append({"event_id":e["id"],"matched_ips":matched,"status":"candidate"})
    return findings

def playbook(findings):
    return [{"event_id":f["event_id"],"action":"human_review","execution":"not_executed"} for f in findings]

def run(events, indicators):
    findings=correlate(events,indicators)
    return {"findings":findings,"advisory_playbook":playbook(findings)}

if __name__=="__main__":
    print(json.dumps(run([{"id":"evt-1","source":"192.0.2.10","destination":"198.51.100.5"}],[{"ip":"198.51.100.5"}]),indent=2))
