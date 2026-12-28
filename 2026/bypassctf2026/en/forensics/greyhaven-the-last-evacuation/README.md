# BYPASS CTF 2026-27 Quals - [Forensics] Greyhaven: The Last Evacuation

| Category | Points | Solved |
|---|---|---|
| Forensics | 150 | 2026-12-26 22:27 KST |

### Description

> In the final hours before its collapse, an evacuation register was transmitted through the last operational relay. When the survivors returned, the original records were missing, and the recovered copies contradicted one another.
>
> Thirteen collections of digital evidence remain scattered across abandoned systems. Reconstruct the events, distinguish authentic records from misleading artifacts, and uncover what really survived the evacuation.
>
> **Not everything that survived can be trusted.**
>
> Answer the four investigation questions provided in the README to reconstruct the flag.
>
> **Flag format:** `BYPASS_CTF{part1_part2_part3_part4}`

<br>

### Analysis

Unpacking it gave 13 evidence collections and a README.

There are four questions, and the answers must all belong to the same event.

```text
1. Which export run was durably committed by the verified operator? (run_id)
2. Which relay acknowledgement confirms the accepted write of the finalized receipt? (ack_id)
3. What archive key is recovered from the committed document reconstruction? (archive_key)
4. Which closure identifier has both independent reviewers accepting the exact sealed register? (closure_id)
```

I checked the hash list of 558 entries, and only README.md did not match. Hm?

The questions are also in `closure_protocol.md` of collection 13, whose hash matches, with the same wording, so I went ahead as it was.

The incident report in collection 1 has the conditions for the dispatch to look for.

It is an evacuation at west-gate, the state is `ISSUED`, the last four characters of the seal are `7C2F`, and the time is 19:28:55~19:29:20 UTC.

Of the 49 rows of dispatch records, 3 met these conditions.

<br>

### Exploit

Each collection holds an identifier that points to a record in the next one.

They link in the order dispatch, access, workstation, mail, browser, scanner, relay packets, recorder, journal, fragments, backup, sealed copy, review.

Fakes with a different state are mixed into each collection, so I kept only the ones with a matching state and hash and followed the links to the end.

`step` is a function that prints the remaining rows and returns them unchanged.

The workstation clocks are off from UTC, so the offset has to be subtracted before comparing with the access time.

```python
from datetime import datetime as D,timedelta as T
r=sys.argv[1]; g=lambda p:sorted(glob.glob(r+'/'+p)); sha=lambda b:hashlib.sha256(b).hexdigest()
t=lambda s:D.fromisoformat(s.replace('Z',''))
# ...
u=lambda e:t(e['local_timestamp'])-T(seconds=int(off[e['workstation']]['offset_seconds']))
# ...
for w in step('03 commit',[e for e in wk if e['session_id']==s['session_id'] and e['workstation']==s['workstation'] and e['dispatch_id']==x['dispatch_id'] and e['event_type']=='EXPORT_COMMIT' and 0<=(u(e)-t(s['event_utc'])).total_seconds()<=120]):
```

Number 10 has 3 fragments with 2 candidates each.

I picked the combination whose joined SHA-256 equals the value in the journal.

```python
F=[y for y in frag if y['bundle_id']==j['bundle_id'] and int(y['revision'])==j['revision']]
L=[[(y['filename'],open(g('*10*/fragments/'+y['filename'])[0],'rb').read()) for y in F if int(y['fragment_index'])==i] for i in sorted({int(y['fragment_index']) for y in F})]
ok=[c for c in itertools.product(*L) if sha(b''.join(q[1] for q in c))==j['document_sha256']]
```

For the backup in number 11 I used the latest `VERIFIED` one from before the blackout at 20:00:00 UTC, and for number 13 I accepted only the ones where both reviewers were `ACCEPTED`.

`BO` is the blackout time.

```python
S=[y for y in S if y['state']=='VERIFIED' and t(y['created_utc'])<=BO]
for y in sorted(S,key=lambda y:y['created_utc'])[-1:]:
# ...
 R=[k for k in clo if k['manifest_id']==M['manifest_id'] and k['member_sha256']==y['member_sha256']];step('13 reviews',R)
 for cid in sorted({k['closure_id'] for k in R}):
  if {'MEDICAL_REVIEW','GATE_REVIEW'}<={k['reviewer_role'] for k in R if k['closure_id']==cid and k['decision']=='ACCEPTED'} and not any(k['closure_id']==cid and k['decision']!='ACCEPTED' for k in R):
   yield w['run_id'],a['ack_id'],doc['archive_key'],cid
```

One candidate has no `COMMITTED` in the journal of number 9, and one has `GATE_REVIEW` as `WITHDRAWN` in number 13.

Only `DS-224E33C1DD` linked all the way to the end.

![Following the three candidates](img/01.png)

Running it without the conditions from the incident report, 46 of the 49 link all the way to the end.

Not everything that linked to the end was the answer.

flag is

***BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}***
