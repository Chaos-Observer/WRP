from pathlib import Path
import json

ROOT=Path(__file__).resolve().parents[1]
PLAN=ROOT/'specs/release/nonpublic-readiness-v1.json'
ALLOWED={'done-scoped','partial-local','blocked-external','deferred-product'}

def main():
 d=json.loads(PLAN.read_text(encoding='utf-8'))
 if d.get('schema')!='wrp-nonpublic-readiness/1': raise SystemExit('FAIL nonpublic readiness: schema')
 gates=d.get('gates',[])
 if len(gates)<20: raise SystemExit('FAIL nonpublic readiness: too few gates')
 ids=[g.get('id') for g in gates]
 if len(set(ids))!=len(ids): raise SystemExit('FAIL nonpublic readiness: duplicate gate id')
 for g in gates:
  if g.get('status') not in ALLOWED: raise SystemExit(f"FAIL nonpublic readiness: {g.get('id')} status")
  for key in ('area','blocker_class','verification'):
   if not isinstance(g.get(key),str) or not g[key].strip(): raise SystemExit(f"FAIL nonpublic readiness: {g.get('id')} missing {key}")
  if not isinstance(g.get('evidence'),list) or not g['evidence']: raise SystemExit(f"FAIL nonpublic readiness: {g.get('id')} evidence")
  if g['status']=='blocked-external' and g.get('local_required') is True: raise SystemExit(f"FAIL nonpublic readiness: external gate marked local {g['id']}")
  if g['status']=='done-scoped' and g.get('blocker_class')!='none': raise SystemExit(f"FAIL nonpublic readiness: done gate blocked {g['id']}")
 counts={s:sum(g['status']==s for g in gates) for s in ALLOWED}
 print('PASS nonpublic readiness:',len(gates),'gates',counts)
 print('  local continuation:',counts['partial-local'],'external blockers:',counts['blocked-external'])
 return 0
if __name__=='__main__': raise SystemExit(main())
