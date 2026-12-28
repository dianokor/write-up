# BYPASS CTF 2026-27 Quals - [Forensics] Greyhaven: The Last Evacuation

| 분야 | 점수 | 풀이 |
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

압축을 풀어보니 증거 묶음 13개와 README가 있다.

질문은 네개이고 답이 모두 같은 사건의 것이어야한다.

```text
1. Which export run was durably committed by the verified operator? (run_id)
2. Which relay acknowledgement confirms the accepted write of the finalized receipt? (ack_id)
3. What archive key is recovered from the committed document reconstruction? (archive_key)
4. Which closure identifier has both independent reviewers accepting the exact sealed register? (closure_id)
```

해시 목록 558개를 확인해보니 README.md 하나만 어긋난다. 음?

질문은 해시가 맞는 13번 묶음의 `closure_protocol.md`에도 똑같이 있어서 그대로 진행했다.

1번 묶음의 사건 보고서에는 찾을 발부의 조건이 있다.

west-gate의 evacuation이고 상태는 `ISSUED`, 봉인 끝 네 글자는 `7C2F`, 시각은 19:28:55~19:29:20 UTC이다.

발부 기록 49줄 가운데 이 조건에 맞는 것은 3개였다.

<br>

### Exploit

묶음마다 다음 묶음의 기록을 가리키는 번호가 들어있다.

발부, 출입, 작업대, 메일, 브라우저, 스캐너, 중계 패킷, 기록기, 저널, 조각, 백업, 봉인본, 검토 순서로 이어진다.

묶음마다 상태가 다른 가짜가 섞여 있어 상태와 해시가 맞는 것만 남기며 끝까지 이어보았다.

`step`은 남은 줄을 출력하고 그대로 돌려주는 함수이다.

작업대 시계는 UTC와 어긋나 있어서 보정값을 뺀 뒤 출입 시각과 비교해야한다.

```python
from datetime import datetime as D,timedelta as T
r=sys.argv[1]; g=lambda p:sorted(glob.glob(r+'/'+p)); sha=lambda b:hashlib.sha256(b).hexdigest()
t=lambda s:D.fromisoformat(s.replace('Z',''))
# ...
u=lambda e:t(e['local_timestamp'])-T(seconds=int(off[e['workstation']]['offset_seconds']))
# ...
for w in step('03 commit',[e for e in wk if e['session_id']==s['session_id'] and e['workstation']==s['workstation'] and e['dispatch_id']==x['dispatch_id'] and e['event_type']=='EXPORT_COMMIT' and 0<=(u(e)-t(s['event_utc'])).total_seconds()<=120]):
```

10번은 조각 3개에 후보가 2개씩 있다.

이어붙인 SHA-256이 저널의 값과 같은 조합을 골랐다.

```python
F=[y for y in frag if y['bundle_id']==j['bundle_id'] and int(y['revision'])==j['revision']]
L=[[(y['filename'],open(g('*10*/fragments/'+y['filename'])[0],'rb').read()) for y in F if int(y['fragment_index'])==i] for i in sorted({int(y['fragment_index']) for y in F})]
ok=[c for c in itertools.product(*L) if sha(b''.join(q[1] for q in c))==j['document_sha256']]
```

11번 백업은 20:00:00 UTC 정전 전의 `VERIFIED` 중 가장 늦은 것을 쓰고, 13번은 검토자 둘이 모두 `ACCEPTED`인 것만 인정했다.

`BO`가 정전 시각이다.

```python
S=[y for y in S if y['state']=='VERIFIED' and t(y['created_utc'])<=BO]
for y in sorted(S,key=lambda y:y['created_utc'])[-1:]:
# ...
 R=[k for k in clo if k['manifest_id']==M['manifest_id'] and k['member_sha256']==y['member_sha256']];step('13 reviews',R)
 for cid in sorted({k['closure_id'] for k in R}):
  if {'MEDICAL_REVIEW','GATE_REVIEW'}<={k['reviewer_role'] for k in R if k['closure_id']==cid and k['decision']=='ACCEPTED'} and not any(k['closure_id']==cid and k['decision']!='ACCEPTED' for k in R):
   yield w['run_id'],a['ack_id'],doc['archive_key'],cid
```

후보 하나는 9번 저널에 `COMMITTED`가 없고, 하나는 13번에서 `GATE_REVIEW`가 `WITHDRAWN`이다.

`DS-224E33C1DD`만 끝까지 이어졌다.

![후보 셋을 이어본 결과](img/01.png)

사건 보고서의 조건을 빼고 돌려보니 49개 중 46개가 끝까지 이어진다.

이어진다고 다 답은 아니었다.

flag is

***BYPASS_CTF{RUN-19B7067568_ACK-59B72360AA_AK-6D62D1450D_CL-0B39B69950}***
