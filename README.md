# Huginn

[![CI](https://github.com/yggdrasil-iiot/huginn/actions/workflows/ci.yml/badge.svg)](https://github.com/yggdrasil-iiot/huginn/actions/workflows/ci.yml)
![Java](https://img.shields.io/badge/Java-17-orange?logo=openjdk&logoColor=white)
![Build](https://img.shields.io/badge/build-Maven%20multi--module-blue)
![Tests](https://img.shields.io/badge/tests-313-brightgreen)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)

**[Yggdrasil](https://github.com/yggdrasil-iiot) IIoT 스파인의 관측·대조 모듈로, *선언된* 내용과 실제 네트워크를 오간 트래픽을 비교한다.** pcap 캡처에서 Modbus/TCP와 S7comm을 읽으며, Zeek ICSNPP 로그에서는 S7comm-plus도 읽는다.

> **Fail-closed는 게이트를 지나는 통신만 막는다. Huginn은 지나지 않은 통신을 본다.**

[Bifrost](https://github.com/yggdrasil-iiot/bifrost)는 *OT/IT 경계를 넘어도 되는 통신*을 선언하고, 머지 전(pre-merge) 게이트와 런타임 엣지(Heimdall)가 이를 강제한다. 하지만 PLC에 직접 연결된 엔지니어링 워크스테이션, 세그먼트에 붙은 미등록 장비, 브로커를 우회하는 경로는 어느 것도 게이트를 지나지 않으므로 이를 알 수 있는 곳이 없다. Huginn은 pcap을 읽어 실제로 흐른 산업용 트래픽을 디코딩하고, **선언된 통신 정책과 대조**해 선언되지 않은 통신을 찾아낸다.

상용 OT 모니터링은 비교할 선언이 없으므로 트래픽 자체에서 "정상"을 도출해야 한다 — 대개 시그니처와 프로토콜 인식 규칙을 함께 쓰는 **학습된** 행위 베이스라인(baseline)이다. Yggdrasil 제품군에서는 **계약이 곧 허용 목록(allowlist)**이므로 이 도구는 학습 대신 비교한다. 학습할 모델도, 튜닝할 베이스라인도 없다.

```
declare (Bifrost) → enforce (gate · Heimdall) → observe (Huginn) → reconcile (Huginn)
   what may            block it at              what actually        difference =
   cross                the gate                 crossed              bypass
```

## IEC 62443 용어로 보면

62443에서는 플랜트를 **존(zone)**과 그 사이의 **콘딧(conduit)**으로 나누며, 운영 요구사항은 한 번 그려 두고 끝내는 도면이 아니다. 가이드 문서에는 **모든 통신 경로를 최신 상태로 유지하는 목록** — 프로토콜, 빈도, 영향받는 자산, 책임 주체 — 이 나와 있으며, 감사관이 이를 명확히 요구한다는 내용도 적혀 있다. 시스템 요구사항의 연속 모니터링(SR 6.2)도 같은 개념이다.

**Huginn은 이 목록의 실측 쪽 절반을 만들고, 선언된 쪽 절반과 대조한다.** 선언되지 않은 경로 하나당 한 행을 출력한다. 누가 누구와 통신했는지, 어떤 프로토콜을 썼는지, 무슨 동작을 했는지, 어느 객체에 접근했는지가 각 행에 담긴다.

핵심은 기존 방식과의 차이다. 애초에 아무도 콘딧을 선언하지 않기 때문에, 보통은 정상 트래픽으로 *베이스라인을 잡고* 여기서 벗어나면 경보를 울린다. 실제 제품에서는 시그니처와 프로토콜 인식 규칙을 이 베이스라인과 함께 두지만, **학습**해야 하는 부분은 베이스라인이며 선언으로 대체하는 부분도 바로 베이스라인이다. 여기서는 기본 차단(deny-by-default) 방식의 `CommunicationPolicy`로 콘딧을 선언하므로, Huginn은 학습하지 않고 비교한다. **학습할 모델도 없고, 드리프트(drift)가 생길 베이스라인도 없다. 베이스라인 자체가 없기 때문이다.** 한 번도 선언되지 않은 콘딧은 학습 기간이 지난 뒤가 아니라 첫 패킷에서 바로 탐지 항목(finding)으로 올라온다.

Huginn이 실제 콘딧 원장에 아직 제공하지 못하는 항목도 있다. **빈도**(탐지 항목에는 경로가 있다는 사실만 나오며 사용 빈도는 나오지 않는다), **소유 주체**(트래픽에서 도출할 수 없으며 선언 쪽에서 가져와야 한다), 그리고 Huginn이 디코딩하지 않는 프로토콜 위를 오가는 콘딧(열거하지 않고 범위 외로 집계한다)이 여기에 속한다. 이 공백과 이를 채워야 하는 요건은 [Bifrost의 `docs/ENTERPRISE.md` §5](https://github.com/yggdrasil-iiot/bifrost/blob/main/docs/ENTERPRISE.md#5-conduit-inventory)에 정리되어 있다.

이는 이 도구가 하는 일을 설명하는 방식일 뿐, 적합성 주장이 아니다. 여기에는 어떤 인증도 없으며, 62443-3-3에서 요구하는 사항은 원장 하나보다 훨씬 많다.

## 사용법

```bash
mvn -DskipTests package
java -jar cli/target/huginn.jar capture.pcap examples/policy.yaml
```

종료 코드: **0** 위반 없음 · **1** 위반 발견 · **2** 사용법, 입력 또는 계약 오류. **위반이 없으면 `UNDECIDABLE` 수가 많아도 0으로 종료한다** — 커버리지는 항상 리포트에 출력되므로 종료 코드에까지 담을 필요가 없다.

**정책의 출처.** 직접 작성하거나, Bifrost가 관리하는 장비라면 생성한다. `gates conduit-project <registry> --edge <ip> --bind <equipment>=<ip>`를 실행하면 관리 대상 엣지만 그 장비에 쓸 수 있다는 정책 조각이 정확히 이 형식으로 출력되며, Huginn은 이를 수정 없이 읽는다(Huginn 코드에는 Bifrost 관련 부분이 전혀 없고, 파일 하나만 경계를 넘는다). 이 조각의 헤더에 적힌 두 가지는 여기서도 짚고 넘어갈 만하다. 장비-주소 바인딩은 네트워크 트래픽에서 탐지한 것이 아니라 **사람이 선언한 것**이며, 이 파일은 **조각**이다 — 누가 *쓸* 수 있는지만 적혀 있고 누가 정당하게 *읽을* 수 있는지는 적혀 있지 않으므로, 단독으로 실행하지 말고 현장 정책에 병합해야 한다. 그러면 다른 호스트가 엣지가 쓰지도 않는 프로토콜로 관리 대상 장비에 쓰는 행위가 바로 이 도구가 찾아내려는 우회다. 4SICS 캡처 파일을 대상으로 Bifrost의 [`run-huginn-seam-gate.sh`](https://github.com/yggdrasil-iiot/bifrost/blob/main/scripts/run-huginn-seam-gate.sh)에서 종단 간으로 입증됐다.

정책은 기본 차단(deny-by-default)이다. 명시한 통신만 허용한다([`examples/policy.yaml`](examples/policy.yaml) 발췌; 파일에는 READ 전용 규칙을 둔 historian 피어도 있음):

```yaml
version: 1
peers:
  - id: hmi-01
    address: 10.0.1.20
  - id: plc-mixer
    address: 10.0.2.11
allowed:
  - from: hmi-01
    to: plc-mixer
    protocol: MODBUS_TCP
    access: [READ, WRITE]
```

리포트에는 **위반과 함께 커버리지**가 실린다. 커버리지가 없으면 "위반 0건"은 *깨끗하다*는 뜻일 수도, *거의 읽지 못했다*는 뜻일 수도 있다.

```
Huginn — 통신 대사 결과
  처리 패킷            246,137        packets processed
  대상 외 패킷          37,197        packets out of scope
  해독한 대화                2        conversations decoded
  대상 외 대화           7,288        conversations out of scope
  UNDECIDABLE 대화           0        conversations we could not judge
  UNDECIDABLE 관찰           1        observations we could not judge
  미관측 바이트         85,525 (2.4%) bytes we never saw

  프로토콜        해독 대화  UNDEC 대화        관찰  UNDEC 관찰       미관측 바이트
  MODBUS_TCP             0           0           0           0           0 (0.0%)
  S7COMM                 2           0      23,733           1      85,525 (2.4%)

위반 23건                             23 violations
  [HIGH] 10.10.10.30:49152 → 10.10.10.10:102  S7COMM WRITE  sym:m/16
```

> 리포트 본문은 한국어이며, 위의 주석은 이 README 전용이다. 콘솔 기본값이 cp949인 Windows에서는 `chcp 65001`을 설정하고 `-Dstdout.encoding=UTF-8`을 지정해 실행한다.

세 수치는 서로 다른 세 가지 질문의 답이며, 어느 하나가 다른 하나를 대신하지 못한다. **`UNDECIDABLE` 대화**는 읽었지만 판정하지 못한 트래픽이고, **`UNDECIDABLE` 관찰**은 분류하지 못한 개별 요청이며, **미관측 바이트**는 아예 보지 못한 바이트 — 캡처에서 누락된 바이트와 수신했지만 프레이밍하지 못한 바이트의 합이다. 프로토콜별 표를 따로 두는 이유는 한 프로토콜이 대부분을 차지하는 캡처에서 다른 프로토콜이 얼마나 빈약한지 합산 리포트에서는 드러나지 않기 때문이다.

### Zeek ICSNPP 로그에서 읽기

```bash
java -jar cli/target/huginn.jar --zeek-log s7comm.log --zeek-log s7comm_plus.log --zeek-log modbus_detailed.log policy.yaml
```

많은 OT 모니터링 스택(예: Malcolm, Security Onion)에서는 이미 ICSNPP와 함께 Zeek을 실행하므로, Huginn은 파서를 새로 추가하는 대신 현장에서 이미 생성하는 로그를 읽는다. 주된 이점은 Huginn 자체 디코더가 파싱하지 못하는 **S7comm-plus**(최신 S7-1200/1500 펌웨어의 프로토콜)를 `s7comm_plus.log`에서 관찰할 수 있다는 점이다. Huginn 자체 디코더는 바뀌지 않았으며, 정책 대사에도 동일한 `Reconciler`를 사용한다.

- `--zeek-log <file>` 쌍을 하나 이상 전달하고 마지막 인자로 정책 파일을 지정한다. `huginn <capture.pcap> <policy.yaml>` 형식과 종료 코드는 그대로다.
- 디렉터리는 받아들이지 않으므로 로테이션된 사본이나 겹치는 내보내기 파일이 중복 집계되지 않는다. 같은 파일을 두 번 넘기면 거부한다(종료 코드 2).
- 파일은 파일 이름이 아니라 `#path` 헤더(`s7comm`, `s7comm_plus`, `modbus_detailed`)로 식별한다. 그 밖의 `#path`는 거부한다(종료 코드 2). Zeek의 ASCII TSV 형식만 읽으며, JSON-lines 로그는 Zeek을 `LogAscii::use_json=F`(기본값)로 실행하라는 메시지와 함께 거부한다.
- 헤더 선언(`#separator`, `#unset_field`, `#empty_field`)은 임의로 가정하지 않고 그대로 따른다. 컬럼은 이름으로 읽으므로 순서가 바뀌거나 추가 컬럼이 있어도 문제없다. Huginn이 사용하는 컬럼이 빠졌거나 `#types`가 달라졌으면 그 컬럼 이름을 알리며 거부한다(종료 코드 2).
- 고정 버전(ICSNPP에는 태그된 릴리스가 없다): cisagov/icsnpp-s7comm `102a35c` (2026-10-22), cisagov/icsnpp-modbus `6dd3dab` (2026-10-17), Zeek 9.0.1.

정책에 `S7COMM`과 분리된 프로토콜 이름 **`S7COMM_PLUS`**가 추가된다. 둘을 하나로 합치면 S7-300용으로 작성한 `S7COMM: [READ]` 규칙이 S7-1500 대상 S7comm-plus 읽기까지 조용히 허용하게 된다. 정책 버전은 `version: 1`을 유지하므로 기존 정책은 수정 없이 읽힌다. Bifrost 정책 생성은 계속 `S7COMM`을 출력하며, Bifrost 쪽은 아무것도 바뀌지 않았다.

pcap 경로와 마찬가지로 요청만 관찰이 된다:

- `s7comm.log`: ROSCTR 1 (Job)은 요청이고, ROSCTR 2와 3은 응답이다. 종단점은 `id.orig_*`가 아니라 `source_h/source_p → destination_h/destination_p`(ICSNPP의 실제 송신자 컬럼)에서 가져온다. 접근 유형은 pcap 경로와 같은 `S7Access` 테이블을 사용한다. 로그에는 변수 주소가 없으므로 `objectRef`는 읽기/쓰기의 경우 `fc:4` / `fc:5`, 제어 함수의 경우 기존 제어 이름(`plc-stop`, `upload-start`, …)이 되며, PLC Control에는 ICSNPP가 기록한 서비스 이름이 포함된다(예: `plc-control (PLC Start / Stop)`). pcap 경로도 User-Data를 해석하지 않으므로 User-Data (ROSCTR 7) 요청(함수 `0x4X`)은 `userdata:Request: CPU Functions/Read SZL` 같은 `objectRef`와 함께 `UNDECIDABLE`이 되며, `0x8X` 행은 응답이다.
- `s7comm_plus.log`: opcode `0x31` (Request)만 관찰하며, `0x32` 응답과 `0x33` 알림(PLC가 전송)은 관찰하지 않는다. `decode`에 새로 추가된 `S7PlusAccess` 테이블은 다음과 같다. READ = Get Multi Variables `0x054c`, Get Variable Sub Streamed `0x0586`, Explore `0x04bb`; WRITE = Set Variable `0x04f2`, Set Multi Variables `0x0542`; UNDECIDABLE = Create Object `0x04ca`(모든 세션의 첫 메시지이기도 하다), Delete Object `0x04d4`, Begin Sequence `0x0556`, End Sequence `0x0560`, Invoke `0x056b`, Get Link `0x0524`. WRITE는 하한이다. S7-1200/1500의 CPU 실행/정지도 CPU 객체의 Set Variable로 전달되며, 로그에는 둘을 구분할 객체 ID가 없다. `objectRef`는 `fn:<function_name>`(예: `fn:Set Variable`)이다.
- `modbus_detailed.log`: 한 행은 패킷이 아니라 트랜잭션이며, ICSNPP가 transaction id 기준으로 요청과 응답의 짝을 맞춘다. 방향 컬럼은 없으며 송신자는 `id.orig_*`다. `matched=T`는 요청이 관측됐다는 뜻이므로 관찰 1건이 된다. `matched=F`이면서 요청 컬럼(`address`, `quantity`, `request_values`, `request_subfunction_code`, `request_data`)이 있으면 단독 요청이므로 관찰 1건이 되고, 없으면 방향 미확정이다. ICSNPP가 별도 처리하지 않는 함수(FC 7, 11, 12, 17 …)는 메시지당 헤더만 담긴 행 하나가 기록된다. 같은 연결, transaction id, 함수로 연속된 두 행이 나오면 요청 1건이고, 단독 행은 방향 미확정이다. 짝이 맞는 요청이 없는 예외 응답도 방향 미확정이다. 함수 이름은 Zeek 자체 `Modbus::function_codes` 테이블을 사용해 코드로 변환한 뒤 pcap 경로와 같은 `ModbusAccess` / `ModbusObjectRef`에 넘기므로 `holding:40001` 표기가 동일하다. FC 43은 `mei_type`이 정확히 `Read Device Identification`일 때만 READ다. 로그에는 FC 23 주소와 Read Device ID 코드가 없으므로 각각 `fc:23` / `fc:43`으로 표시된다.
- 방향을 확정할 수 없는 행은 임의로 관찰을 만들어 내지 않는다. pcap 경로에서 한 방향만 잡힌 대화가 분류되는 자리와 똑같이 **연결당 `UNDECIDABLE` 1건**으로 기록한다.

위반 목록은 pcap일 때와 똑같이 출력한다. 커버리지는 다르다. 로그에는 패킷, 바이트, 대화 수가 없으므로 리포트에 출력하지 않고, 대신 모든 행을 집계한다 — 행 = 요청 행 + 응답·알림 행 + 방향 미확정 행. 두 프로토콜을 모두 선언했을 때 ICSNPP `s7comm_plus.pcap` 트레이스 로그의 결과:

```
Huginn — 통신 대사 결과 (Zeek 로그)
  읽은 로그 파일             2        files read
  읽은 행                  155        rows read
  요청 행                   51        request rows
  응답·알림 행             104        response / notification rows
  방향 미확정 행             0        direction-unknown rows
  관찰                      51        observations
  UNDECIDABLE 관찰           1        observations we could not judge
  패킷·바이트 커버리지 없음 — 로그에 없는 통신은 이 수에도 없다
                                      no packet/byte coverage — what is not in the log is not in these numbers either

  로그             프로토콜               행       요청  응답·알림     미확정       관찰  UNDEC 관찰
  s7comm           S7COMM               34         17         17          0         17           1
  s7comm_plus      S7COMM_PLUS         121         34         87          0         34           0

위반 없음                             no violations
```

로그 경로에서는 로그에 있는 내용을 판정하며, 4SICS 캡처에서 pcap 경로와 비교한 내용은 [`samples/README.md`](samples/README.md)에 나와 있다.

## 원칙 — 그리고 이를 지키는 테스트

| 주장 | 테스트 |
|---|---|
| 프로토콜은 **포트가 아니라 프레이밍**으로 판정한다 — 우회하려는 쪽은 포트를 바꾼다 | `ModbusFramerTest.protocolId가_0이_아니면_프레임이_아니다` · `EndToEndTest.포트가_502여도_프레이밍이_아니면_Modbus로_치지_않는다` |
| 방향은 **포트가 아니라 PDU 형태**로 판정한다 — 포트 휴리스틱으로는 거울상을 구분할 수 없다 | `ModbusObserverTest.서버_포트가_더_높아도_형태로_판정한다` · `클라이언트가_특권_포트를_바인딩해도_형태로_판정한다` |
| S7은 신호를 조합할 필요가 전혀 없다 — **ROSCTR에 요청과 응답이 명시되어 있다** | `S7DecoderTest.응답만_잡힌_캡처는_판정하지_않는다` · `양쪽_방향에_모두_요청이_있으면_판정하지_않는다` |
| **요청만 관찰이 된다** — 응답까지 관찰하면 정상 트래픽이 위반으로 잡힌다 | `ModbusObserverTest.요청만_Observation이_된다` |
| 한 방향만 잡힌 캡처는 요청이라고 **단정하지 않는다** | `ModbusObserverTest.한_방향만_잡힌_캡처는_요청으로_단정하지_않는다` |
| SYN과 PDU 형태가 어긋나면 **어느 쪽도 신뢰하지 않는다** | `ModbusObserverTest.SYN과_형태가_어긋나면_판정하지_않는다` |
| 알 수 없는 함수 코드를 조용히 READ로 취급하지 않는다 — FC 43은 **MEI 14일 때만** READ이며, MEI 13에는 읽기와 쓰기가 모두 담기므로 `UNDECIDABLE`로 남는다 | `ModbusAccessTest.장치식별_조회는_읽기다` · `CANopen_전송은_여전히_UNDECIDABLE이다` |
| 비산업 스트림은 `UNDECIDABLE`이 아니라 **대상 외**다 | `EndToEndTest.비산업_트래픽은_UNDECIDABLE이_아니라_대상_외로_센다` |
| TCP 결손 이후의 구간은 **처음부터 끝까지 깔끔하게 프레이밍될 때만** 받아들인다 — 프레임 중간에서 시작하는 구간은 통째로 버린다 | `RunReaderTest.이후_구간은_잔여가_0일_때만_받는다` |
| **어떤 바이트열도 두 프레이머를 동시에 만족하지 않는다** — 상충하는 단일 필드의 65,536개 값 전체에 실제 프레이머를 돌려 전수 검증했다 | `CoexistenceTest.어떤_바이트열도_두_프레이머에_동시에_걸리지_않는다` |
| 세 대화 카운터의 **합은 전체 수와 같다** — 누락되거나 중복 집계되는 대화가 없다 | `ModbusObserverTest.대화_수는_세_계수의_합과_같다` |
| 입력이 같으면 리포트도 같다 | `EndToEndTest.같은_입력에_같은_리포트가_나온다` |
| **S7comm-plus는 독립된 정책 이름이다** — `S7COMM` 규칙에 포함되지 않는다 | `PolicyReconcileIntegrationTest.S7COMM_허용은_S7COMM_PLUS_를_허용하지_않는다` · `ZeekEndToEndTest.S7COMM_선언은_S7comm_plus_를_덮지_않는다` |
| **pcap과 Zeek 로그에서 읽은 같은 요청은 동일하게 판정한다** | `IcsnppCrossCheckTest.snap7_은_두_길이_같은_요청을_같게_판정한다` · `modbus_example_은_대상_표기까지_같다` |
| 위반은 실제로 잡아낸다 — 깨끗한 입력에서 위반 0건이 나와도 아무것도 입증되지 않는다 | `EndToEndTest.미등록_장비의_쓰기를_잡는다` · `미등록_호스트가_PLC를_정지시키면_HIGH로_잡는다` |

## 실제 캡처 검증

[4SICS ICS Lab](https://www.netresec.com/?page=PCAP4SICS) 캡처 세 건(2.3M / 1.25M / 246K 패킷)에서 **tshark 4.6.8**과 교차 검증했다. Huginn은 프레이밍으로, tshark는 포트로 판단한다. 두 결과가 일치할 때 각각은 상대를 반증하는 시도가 된다.

| 검증 항목 | tshark | Huginn | |
|---|---:|---:|---|
| 전체 프레임 · 비-TCP 패킷 (151020) | 246,137 · 37,197 | 246,137 · 37,197 | 일치 |
| Modbus 요청 패킷 (151022) | 49,776 | 49,767 | 9건 차이 — 단위가 다름(설명함) |
| S7 요청, ROSCTR 1 (세 건 모두) | 23,732 / 86,403 / 53,217 | 23,732 / 86,403 / 53,217 | **정확히 일치** |
| 응답 (Modbus 49,786 · S7 163,351) | — | **0건 관측** | 설계 의도 |
| 1200SYM 주소 (151020) | `area2 0x0052` · LID 16×9 · 17×1 · 18×8 | `sym:m/16`×9 · `sym:m/17`×1 · `sym:m/18`×8 | 필드 단위 일치 |
| FC 43 장치 식별 (151022) | `read_device_id` 1 ×19 · 2 ×5 | 19 · 2 보고 | 일관됨 |

마지막 행은 패킷이 아니라 *탐지 항목*(finding)을 센다. 보고되지 않은 device-ID-2 요청 세 건은 정책에 선언된 피어로 향했으므로 허용되어 탐지 항목이 나오지 않는다. Modbus 요청 행 역시 서로 다른 단위를 비교하며(tshark는 패킷 수를, Huginn은 요청 프레임과 `UNDECIDABLE` 표지 수를 합산한다), 9건 모두의 내역이 `samples/README.md`에 정리되어 있다. 나머지 행은 같은 단위끼리 비교한다.

실제 데이터에서 나온 탐지 항목에는 **미등록 호스트가 S7로 PLC에 쓰는 행위**와 **장치 열거 스윕**(device-enumeration sweep)—호스트 하나가 Read Device Identification으로 PLC 여섯 대를 차례로 탐색하는 행위—이 포함된다.

추가 교차 검증 두 건으로 pcap 경로와 Zeek 로그 경로를 비교한다. ICSNPP 자체 트레이스에서는 두 경로에서 판단한 요청(READ/WRITE/CONTROL)이 동일하며, 타임스탬프, `UNDECIDABLE`, 로그에 없는 대상 표기만 다르다. CI는 매 빌드마다 이 검증을 실행한다. 4SICS 캡처에서는 로그에 남은 요청 수가 실제 와이어보다 적다. 151020에서는 6.6시간짜리 연결 가운데 초반 ~50분 이후 `s7comm.log` 기록이 거의 멈춘다. 151021에서는 Read Device Identification 요청 다섯 건이 단독 요청과 단독 응답을 구분할 수 없는 같은 형태의 행으로 기록된다. 151022에서는 Zeek이 짝이 되는 요청 없이 FC 23 / FC 15 예외 응답 15,734건을 기록해 이 쓰기 작업들은 요청으로 나타나지 않는다. 수치와 원인은 [`samples/README.md`](samples/README.md#zeek-icsnpp-로그로-같은-캡처를-읽으면-2026-11-01)에 정리되어 있다.

수치, 방법, 반증 판정 결과는 [`samples/README.md`](samples/README.md)에 기록되어 있다.

## 모듈

```
pcap/       pcap file → packets. Link layer, IPv4, TCP stream reassembly
decode/     Modbus/TCP · S7comm → Observation   ← protocol knowledge ends here
zeek/       Zeek ICSNPP logs → Observation
contract/   reads CommunicationPolicy
reconcile/  observed ↔ declared → Finding       ← pure logic. No I/O, no protocol knowledge
cli/        entry point and report
```

`pcap`, `decode`, `reconcile`에는 서드파티 런타임 의존성이 없으며, `contract`만 YAML 읽기에 Jackson을 사용한다.

**`decode` 경계는 주장이 아니라 시험으로 검증했다.** 두 번째 프로토콜로 S7comm을 추가할 때 `decode` 바깥에서 바뀐 코드는 정확히 **파일 두 개, 네 줄**(enum 상수 하나와 파이프라인 진입점 이름)이었고, 기존 테스트 31개는 단 하나의 수정도 없이 통과했다.

`zeek/`에는 헤더, 어느 행이 요청인지, 어느 열이 송신자인지 같은 로그 형식 지식만 들어 있다. 기능 코드 테이블은 `decode`에 그대로 두고 재사용하므로, pcap에서 읽은 요청과 Zeek 로그에서 읽은 같은 요청을 동일한 테이블로 판단한다. `zeek`에도 서드파티 런타임 의존성이 없다. `zeek/`와 `cli/` 바깥에서는 로그 경로를 추가하면서 `reconcile`의 enum 상수 하나(`S7COMM_PLUS`)를 바꿨고, `decode`에 `S7PlusAccess` 테이블과 public 메서드 하나(`S7ObjectRef.ofFunction`)를 추가했다.

```bash
mvn test
```

테스트는 313개다. 이 중 7개는 4SICS 캡처(`HUGINN_SAMPLES`), 3개는 그 캡처의 Zeek 로그(`HUGINN_ZEEK_SAMPLES`), 2개는 ICSNPP 트레이스(`HUGINN_ICSNPP_TRACES`)가 필요하며, 없으면 건너뛰므로 일반 `mvn test`는 301개를 실행한다. CI는 ICSNPP 트레이스를 내려받아 303개를 실행한다.

## 하지 않는 일과 그 이유

| 하지 않는 일 | 이유 |
|---|---|
| **실시간 캡처** | 권한과 환경에 의존해 테스트의 결정성이 깨진다. 어느 쪽이든 파서와 대조기(reconciler)는 같으므로 소스 어댑터는 나중에 추가할 수 있다 |
| **능동 스캐닝** | OT에서는 스캔이 설비를 멈출 수 있다. 수동 관측이 원칙이다 |
| **자동 차단 또는 수정** | **보고만 하고 고치지 않는다.** 판단이 틀렸을 때 자동 수정은 피해를 키운다 |
| **OPC UA · Sparkplug 디코딩** | 이 프로토콜들이 *바로* 거버넌스 경로이므로 우회 후보가 아니다 |
| **pcap에서 S7comm-plus 디코딩** · **Userdata(ROSCTR 7) 해석** | S7comm-plus는 대신 Zeek ICSNPP 로그(`--zeek-log`)에서 읽는다. 4SICS 캡처에는 디코더를 검증할 S7comm-plus 프레임이 하나도 없다. Userdata는 어느 경로에서도 해석하지 않으며, 로그 경로에서 Userdata 요청은 `UNDECIDABLE`이다 |
| **S7 제어의 하위 서비스 파싱** | `0x28`의 실제 동작은 가변 길이 서비스 문자열에, 블록 함수의 대상은 파일명 형태의 식별자에 들어 있다. 대조할 실제 캡처가 없는 상태에서 이를 파싱하면 테스트가 직접 만든 픽스처만 검증하게 된다. 모두 일괄 CONTROL로 분류하며, **이는 과분류다** |
| **갭(gap) 이후 재동기화** | TCP 갭 이후의 구간은 오프셋 0부터 끝까지 딱 맞아떨어지는 엄격한 일치(strict fit) 조건에서만 읽는다. 프레임 경계를 *탐색*하지 않는다. 오탐(false positive)이 미탐(miss)보다 비용이 크다 |
| **게이트웨이 뒤 유닛 ID별 판단** | 정책이 IP 기반이므로 시리얼 게이트웨이를 거친 우회는 보이지 않는다 |
| **절대 성능 주장** | 로컬 측정으로 입증할 수 없다 |

## 솔직한 범위와 한계

- **CONTROL은 합성 데이터로만 검증했다.** PLC 정지와 블록 다운로드는 S7에서 가장 중요한 우회 신호지만, 4SICS 캡처에는 그 여덟 개 기능 코드가 하나도 없다. 매핑은 실제 트래픽이 아니라 픽스처로만 동작을 확인했다.
- **재조립(reassembly)이 커버리지를 제한하며, 이는 시행착오 끝에 알아냈다.** 첫 번째 갭까지만 읽었을 때 캡처 세 건에서 관측치의 99.9% / 39% / 36%를 잃었다. 대화 한 건의 거의 전부를 놓치고도 보고서에는 "2 conversations decoded"라고 표시되었다. 이제 갭 이후 구간도 엄격한 일치 조건에서 읽으며, 보고서에 읽지 못한 바이트 수를 함께 기록한다. 엄격한 일치 조건은 실측 근거가 있으며(프레임이 나온 구간 중 잔여 바이트가 남은 사례는 한 건도 없었다), 이 사실은 회귀 테스트로 보호한다.
- **캡처가 단일 데이터셋이다.** 4SICS는 S7comm 비중이 압도적이고, Modbus는 사실상 캡처 한 건에만 실려 있다. 캡처 세 건만으로는 일반화할 수 없다.
- **비표준 포트 산업용 트래픽은 실제 데이터에서 본 적이 없다.** 비표준 포트의 우회 탐지는 합성 캡처로만 입증했다.
- **스트림을 메모리에 보관하며**, 이제 갭 이후 바이트도 포함된다. 대용량 캡처는 수백 MB를 점유한다.
- **로그 경로에서는 Zeek이 기록한 내용만 볼 수 있다.** 4SICS 캡처에서는 로그에 남은 요청이 실제 와이어보다 적다. 보고서에는 방향을 알 수 없는 행 수가 표시되지만, 나머지를 보여 줄 패킷·바이트 커버리지 정보는 없다.
- **`objectRef`는 판단이 아니라 근거다.** 운영자가 조치할 수 있도록 접근한 대상을 표시할 뿐, 판정에는 전혀 영향을 주지 않는다.
- **위에서 다룬 IEC 62443 관점은 업무 설명이지 인증이 아니다.** Huginn은 62443에서 운영자가 유지하도록 요구하는 산출물 하나를 만들며, 그마저도 불완전하다(위 절 참고). 여기 있는 어떤 것도 누구의 평가도 받지 않았다.
- 일부는 AI의 도움을 받아 개발했다. 모든 설계 결정과 기록된 수치는 작성자가 실제 캡처로 검증하고 tshark와 교차 확인했다.

악용 가능한 취약점 제보: [SECURITY.md](SECURITY.md). Huginn의 핵심 역할이 공격자의 영향을 받는 바이트를 파싱하는 일이므로, 충돌, 멈춤, 메모리 고갈을 일으키는 조작된 캡처는 제보 대상이다. 위에 나열한 한계는 이미 밝힌 입장이므로 제보하지 않아도 된다.

설계와 구현 문서는 [`docs/superpowers/`](docs/superpowers/) 아래에 있으며, 각 단계에서 세운 반증 조건과 어떻게 판정했는지도 들어 있다.

## 라이선스

[Apache-2.0](LICENSE)
