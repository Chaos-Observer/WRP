"""Aggregate only files explicitly saved by participants."""
import json
from pathlib import Path
from stats import validate,LIMITS


def summarize(folder):
    reasons={}
    runs={}
    rejected=duplicates=0
    for f in Path(folder).glob('*.json'):
        try:
            with f.open('rb') as stream:
                raw=stream.read(16385)
            if len(raw)>16384:
                raise ValueError()
            d=validate(json.loads(raw))
        except (ValueError,RecursionError,OSError) as e:
            reason=type(e).__name__+(':'+str(e) if type(e)==ValueError else '')
            reasons[reason]=reasons.get(reason,0)+1
            rejected+=1
            continue
        if d['run'] in runs:
            duplicates+=1
            old=runs[d['run']]
            if (old['uptime_s'],sum(sum(a) for a in old['counts'].values())) >= (d['uptime_s'],sum(sum(a) for a in d['counts'].values())):
                continue
        runs[d['run']]=d
    counts={}
    for d in runs.values():
        for op,row in d['counts'].items():
            counts[op]=[a+b for a,b in zip(counts.get(op,[0]*13),row)]
    result={}
    for op,row in counts.items():
        total=sum(row[:3])
        def bound(p):
            if not total:
                return None
            for i,limit in enumerate(LIMITS):
                if sum(row[3:i+4])*100>=total*p:
                    return limit
            return '>10000'
        result[op]=dict(ok=row[0],refused=row[1],errors=row[2],p50_upper_ms=bound(50),p95_upper_ms=bound(95))
    return dict(runs=len(runs),duplicates=duplicates,rejected=rejected,reasons=reasons,operations=result)


if __name__=='__main__':
    import sys
    print(json.dumps(summarize(sys.argv[1]),indent=2))
