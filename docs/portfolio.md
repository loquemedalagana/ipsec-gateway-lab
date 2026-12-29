# IPsec VPN 게이트웨이와 접근통제 분리 설계

> **문서 용도**: Security Infrastructure Technical Portfolio (PDF 빌드용 마크다운 원본)  
> **작성자**: 김승원  
> **기간**: 2026.11.15 – 진행 중 (IaC 확장 예정)  
> **스택**: Linux Network Namespaces (`ip netns`) · xfrm · strongSwan (IKEv2) · nftables · Docker · kind · Cilium 1.20.1  
> **저장소**: `github.com/loquemedalagana/ipsec-gateway-lab`

> **한 줄 요약**  
> 리눅스 커널 기능(`xfrm`, `nftables`)과 IKEv2(strongSwan)로 VPN 게이트웨이를 직접 구성하고, 암호화와 접근통제가 어떻게 분리되어 동작하는지 장애·공격 실험 및 쿠버네티스(Cilium IPsec) 비교로 검증한 기록입니다.

## 0. 요약

### 프로젝트 배경과 검증 질문

정보보안기사를 준비하며 공부한 IPsec(ESP 터널 모드, SA, SPD, IKEv2)과 기본 거부 접근통제가 리눅스 커널과 실제 패킷 수준에서 어떻게 동작하는지 직접 확인하기 위해 이 실습을 만들었습니다. 완성된 VPN 제품을 설치하는 대신, 리눅스 네트워크 네임스페이스 6개(`client`, `net`, `gw`, `app`, `db`, `attacker`)와 셸 스크립트로 게이트웨이를 바닥부터 조립했습니다.

실습을 통해 답하고자 한 질문은 일곱 가지입니다.

1. 외부망 구간에서 터널 트래픽은 ESP로만 보이고, 내부 주소·포트·HTTP 본문은 노출되지 않는가
2. 터널을 통과한 요청이라도 허용 목록에 없는 목적지와 포트는 차단되는가
3. IPsec 터널을 거치지 않은 요청은 게이트웨이에서 차단되는가
4. 차단 시 카운터와 패킷별 로그가 이유별로 일치하게 남는가
5. SA가 삭제되거나 인증이 실패했을 때 요청이 평문으로 유출되지 않는가
6. 수동 키 대신 IKEv2로 키를 협상·교체(rekey)해도 통신이 유지되는가
7. 외부망에서 ARP 스푸핑으로 경로를 탈취당해도 터널 안 기밀성은 유지되며, 정적 ARP로 탈취를 막을 수 있는가

여기에 더해 같은 질문을 쿠버네티스의 노드 간 투명 암호화(Cilium IPsec) 환경에 그대로 적용해, 게이트웨이형 VPN과 어떤 점이 같고 다른지 실측으로 비교했습니다.

### 핵심 판단 네 가지

| 설계 판단 | 선택한 방식 | 트레이드오프 및 이유 | 검증 방식 |
| --- | --- | --- | --- |
| 암호화와 접근통제의 분리 | IPsec(`xfrm`)은 구간 보호, `nftables`는 목적지·포트 통제 | 터널이 뚫려도 허용 목록 밖 내부 서버(`db:5432`)로 확산되지 않음 | 로컬 · CI |
| 협상 실패 시 평문 유출 방지 | `start_action = trap`으로 커널 보안 정책(SP)을 먼저 설치 | SA가 없을 때 요청이 평문으로 빠져나가지 않고 폐기(fail-closed)되나, 사용자에게는 시간 초과로만 보임 | 로컬 · CI |
| 수동 키에서 IKEv2로 전환 | `ip xfrm state` 직접 주입(`v1.2`까지) → strongSwan(IKEv2, X25519, PSK) | 키와 SPI를 자동 협상하고 무중단 키 교체가 가능하지만, 커널 SA만 임의 삭제된 경우 데몬 상태와 어긋남 | 로컬 · CI |
| 정책 차단과 닫힌 포트의 구분 | `db:5432`에 실제 리스너를 띄우고 결과를 `ALLOW / DROP / REFUSED`로 분리 | 단순 실패 여부만 보면 닫힌 포트(`REFUSED`)를 정책 차단(`DROP`)으로 오판하는 문제를 방지 | 로컬 · CI |

### 검증 결과와 범위 요약

| 구분 | 항목 | 상태 | 근거 |
| --- | --- | --- | --- |
| 암호화·접근통제 | 외부망 ESP 확인, 터널 내부 주소·포트 노출 0건, 허용 1건 통과 및 비인가 3건 차단 | 검증 완료 | `run.sh`, `out/` |
| 차단 기록 | 이유별 카운터(`deny_no_tunnel`, `deny_not_allowed`)와 `nflog` 패킷 로그 줄 수 일치 | 검증 완료 | `lab/policy.nft`, `out/drop_*.txt` |
| IKEv2·키 교체 | `ESTABLISHED` 확인, `swanctl --rekey` 후 새 SPI 발급 및 통신 유지, 평문 0건 | 검증 완료 | `out/ike_sas.txt`, `out/ike_rekey.txt`, `out/rekey_wan.txt`, `out/summary.md` |
| 장애 실험 (a~d) | SA 삭제(양측), IKE 재협상, PSK 불일치 시 평문 유출 0건 및 fail-closed 확인 | 검증 완료 | `/proc/net/xfrm_stat`, `out/ike_*.log` |
| ARP 스푸핑 | 경로 탈취 후 ESP 26건 관찰·평문 0건, 대조군 평문 노출, 정적 ARP 캐시 방어 | 검증 완료 | `run.sh` (ARP 절) |
| K8s Cilium 비교 | 노드 간 ESP 암호화, 동일 노드 평문 통신, 네거티브 테스트 2종(`RESULT: FAIL`) | 검증 완료 | `run-cilium.sh`, `cilium/check.sh` |
| 범위 밖 항목 | 인증서·EAP 기반 사용자 인증, 자동 rekey, 이중화, DAI/MACsec, 지연·처리량 측정 | 미포함 | 5장 참고 |

### 문서 구성과 범례

이 문서는 **문제 정의와 설계(1장) → 아키텍처와 구현(2장) → 핵심 실험(3장) → 검증 결과와 트러블슈팅(4장) → 한계와 다음 단계(5장) → 부록** 순으로 구성했습니다.

- `[직접 작성]`: 구성 범위와 검사 기준 정의, ARP 스푸핑 공격 스크립트(`arpspoof` 활용)
- `[로컬 실습 검증]`: 리눅스 네임스페이스(Docker) 및 `kind` 2노드 클러스터에서 직접 실행해 확인한 결과
- `[CI 검증]`: GitHub Actions에서 자동 실행·통과한 결과 (`lab.yml`은 모든 푸시에서 실행, `cilium.yml`은 `cilium/**`, `run-cilium.sh`, `.github/workflows/cilium.yml` 변경 시 푸시·PR 및 수동 실행)
- `[로컬 수동 검증]`: CI에는 포함하지 않고 로컬에서 설정을 바꿔 직접 실행해 확인한 결과

## 1. 문제 정의와 실습 설계

### 1.1 왜 바닥부터 조립했는가

네트워크 보안 이론을 공부할 때 IPsec의 SA·SPD나 방화벽의 기본 거부 원칙은 개념적으로 익숙하지만, 실제 패킷이 커널의 어느 지점에서 암호화되고 어떤 규칙에서 버려지는지는 상용 장비나 추상화된 클라우드 서비스만으로는 확인하기 어렵습니다.

특히 다음 두 가지 오해는 직접 패킷을 잡아 보지 않으면 놓치기 쉽습니다.

1. **암호화가 곧 접근통제라는 오해**: VPN 터널을 연결하면 내부망 전체에 접근할 수 있는 구성이 흔하지만, 암호화는 전송 구간의 기밀성·무결성만 보호합니다. 허용되지 않은 내부 서버나 포트를 막으려면 터널 종단에 별도의 접근통제가 필요합니다.
2. **실패한 연결이 정책 차단이라는 오해**: 테스트 대상 포트가 닫혀 있어도 연결은 실패합니다. 정책이 패킷을 폐기(`DROP`)한 것인지, 서버가 연결을 거부(`REFUSED`)한 것인지 구분하지 않으면 검증 자체가 무의미해집니다.

이 실습은 외부 상용 솔루션 없이 리눅스 커널이 기본 제공하는 `ip netns`, `xfrm`, `nftables`와 오픈소스 IKE 데몬(strongSwan)만으로 전체 경로를 구성해, 이론의 각 항목을 명령어 출력과 패킷 캡처로 1:1 확인하는 데 목적을 두었습니다.

### 1.2 토폴로지와 위협 시나리오

실습 환경은 단일 호스트 안에 6개의 리눅스 네트워크 네임스페이스를 두고, `client`와 `gw` 사이에 외부망을 모사한 브리지(`net: br0`)를 배치한 구조입니다.

![그림 1. 전체 네트워크 토폴로지 및 캡처 지점](diagrams/01_topology.svg)

*그림 1. 실습 네트워크 토폴로지와 패킷 캡처 지점. 외부망(net) 브리지에서 제3자 관점의 암호문을 확인하고, 게이트웨이 내부 인터페이스(gw-app)에서 복호화된 평문 요청을 확인한다.*

| 네임스페이스 | 주소 | 역할 |
| --- | --- | --- |
| `client` | 외부 `10.0.1.2` / 터널 `10.9.0.2` | 사용자 단말. `dummy` 인터페이스(`vip0`)에 터널 안 주소를 부여하고 IKE 데몬 1개 실행 |
| `net` | 브리지 `br0` | 클라이언트와 게이트웨이 사이의 외부망. 제3자 관점의 패킷 캡처 지점 |
| `attacker` | 외부 `10.0.1.3` | `br0`의 세 번째 포트에 연결된 외부망 공격자. ARP 스푸핑 실험에 사용 |
| `gw` | 외부 `10.0.1.1` / 내부 `10.0.2.1`, `10.0.3.1` | VPN 게이트웨이. IPsec 종단, `nftables` 접근제어, IKE 데몬 1개 실행 |
| `app` | `10.0.2.10:8080` | 허용 대상 내부 웹 서버 (`python3 -m http.server`) |
| `db` | `10.0.3.20:5432` | 차단 대상 내부 서버. 포트 오픈 상태에서 정책 차단을 증명하기 위해 실제 리스너 실행 |

이 환경에서 검증하는 위협 시나리오는 네 가지입니다.

- **T1. 외부망 도청 및 경로 탈취**: 공격자가 외부망에서 패킷을 감청하거나 ARP 스푸핑으로 경로에 끼어들어 내부 주소와 HTTP 내용을 탈취하려 합니다.
- **T2. 터널 내부 비인가 접근**: 정상적으로 VPN 터널에 접속한 단말이 허용된 `app:8080` 외의 포트(`app:22`)나 다른 서버(`db:5432`)에 접근하려 합니다.
- **T3. 터널 우회 접근**: IPsec 암호화를 거치지 않은 평문 패킷(`10.0.1.2 → 10.0.2.10:8080`)이 게이트웨이를 통해 내부망으로 진입하려 합니다.
- **T4. 터널 장애 시 평문 유출**: 커널 SA가 삭제되거나 IKE 인증이 실패했을 때, 보호 대상 트래픽이 암호화되지 않은 채 외부망으로 새어 나갑니다.

### 1.3 이론과 리눅스 명령·패킷의 대응

| 보안 이론 | 실습 구현 | 검증 근거 |
| --- | --- | --- |
| ESP (기밀성·무결성) | `proto esp` | 외부망 캡처의 `ESP(spi=…)` |
| 터널 모드 (원본 IP 헤더 보호) | `mode tunnel` | 외부망에 바깥 주소(`10.0.1.2 > 10.0.1.1`)만 노출, `10.9.0.2` 미노출 |
| SA / SAD (보안 연관 데이터베이스, SPI 식별) | 방향별 `ip xfrm state` 2개 | 송수신 방향마다 다른 SPI가 캡처에 기록됨 |
| SPD (보안 정책 데이터베이스) | `ip xfrm policy` (`start_action = trap`) | 보호 대역(`10.9.0.2 ↔ 10.0.2.0/23`) 트래픽만 ESP 적용 |
| 재전송 방지 (순서 번호·윈도우) | `replay-window 32` | 캡처의 순차 증가 `seq=0x1, 0x2, …` |
| 인증 암호화 (AEAD) | `aead rfc4106(gcm(aes))` | `ip xfrm state` 출력 |
| IKEv2 (상호 인증·키 협상) | strongSwan `swanctl.conf` (`auth = psk`, X25519) | `out/ike_sas.txt`의 `ESTABLISHED`, 외부망 `isakmp`(UDP 500) |
| 키 교체(rekey)와 PFS | `swanctl --rekey`, `aes128gcm16-x25519` | `out/summary.md`의 교체 전후 SPI, 요청 연속 통과 |
| ARP (L2 주소 해석) | 커널 기본 동작 | IPsec은 L3부터 보호하므로 캡처 앞단에 `ARP` 평문 노출 |
| 기본 거부 + 명시 허용 | `nftables` `policy drop` + 허용 1줄 | 연결 매트릭스 및 이유별 카운터 |
| 책임추적성 (차단 기록) | `nftables` `log … group N` (`nflog`) | `out/drop_*.txt`의 출발지·목적지·포트 |

## 2. 아키텍처와 구현

### 2.1 ESP 터널 캡슐화와 라우팅 구조

`client` 네임스페이스에는 외부망 인터페이스(`wan0`, `10.0.1.2`)와 별도로 `dummy` 인터페이스(`vip0`, `10.9.0.2/32`)를 두었습니다. 내부 대역(`10.0.2.0/23`)으로 향하는 라우팅에 `src 10.9.0.2`를 지정해, 내부 서버로 보내는 요청이 항상 터널 안 주소를 출발지로 쓰도록 구성했습니다(`lab/setup.sh`). ESP는 전송 모드(Transport Mode)가 아닌 **터널 모드**(Tunnel Mode)를 사용했는데, 원본 IP 헤더의 내부 사설 주소(`10.9.0.2`)와 내부 목적지(`10.0.2.10`)까지 암호화해 외부망에서 내부 토폴로지를 숨기기 위해서입니다.

![그림 2. ESP 터널 모드 패킷 캡슐화 단면도](diagrams/02_esp_encap.svg)

*그림 2. 터널 모드 ESP 캡슐화 구조. 원본 IP 헤더 전체가 암호화 영역에 포함되므로 외부망에서는 바깥 주소(10.0.1.2 ↔ 10.0.1.1)와 SPI만 보인다.*

### 2.2 게이트웨이 접근제어와 이유별 로깅 (`lab/policy.nft`)

게이트웨이(`gw`)의 `forward` 체인은 기본 정책을 `drop`으로 두고, 이미 수립된 연결의 응답과 명시 허용 1건만 통과시킵니다. `ct state established,related accept` 규칙은 리눅스 `conntrack` 기반의 **상태 기반 방화벽**(Stateful Inspection)으로 동작해, 허용된 연결의 응답과 후속 패킷만 통과시킵니다. 핵심은 `meta ipsec exists` 조건으로 **IPsec 터널을 거쳐 복호화된 패킷인지**를 커널 메타데이터로 확인한다는 점입니다.

```nft
table inet gw {
  counter allow_app        { }   # 허용: 터널 사용자 → app:8080
  counter deny_no_tunnel   { }   # 차단: IPsec 터널을 거치지 않고 들어온 패킷
  counter deny_not_allowed { }   # 차단: 터널로 들어왔지만 허용 목록에 없는 목적지

  chain forward {
    type filter hook forward priority 0; policy drop;

    # 이미 허용된 연결의 응답
    ct state established,related accept

    # 명시 허용 1건: 터널로 들어온(meta ipsec exists) 사용자 주소 → app 의 8080
    meta ipsec exists ip saddr 10.9.0.2 ip daddr 10.0.2.10 tcp dport 8080 counter name allow_app accept

    # 나머지는 이유를 나눠 세고, 기록하고, 버린다
    meta ipsec missing counter name deny_no_tunnel log prefix "deny_no_tunnel " group 1 drop
    counter name deny_not_allowed log prefix "deny_not_allowed " group 2 drop
  }
}
```

차단 규칙은 두 갈래로 나누어 카운터와 `nflog` 그룹을 분리했습니다.

- **그룹 1 (`deny_no_tunnel`)**: `meta ipsec missing`에 해당하는 터널 미경유 패킷을 세고 기록합니다.
- **그룹 2 (`deny_not_allowed`)**: 터널로 들어왔지만 허용 목록에 없는 목적지·포트(`app:22`, `db:5432`)를 세고 기록합니다.

`run.sh`는 `gw`에서 `tcpdump -i nflog:1`, `tcpdump -i nflog:2`를 띄워 각각 `out/drop_no_tunnel.txt`, `out/drop_not_allowed.txt`로 저장합니다. 덕분에 "몇 번 막혔는가(카운터)"와 "누가 어디로 가려다 막혔는가(패킷 로그)"가 항상 1:1로 대조됩니다.

### 2.3 키 관리 전환: 수동 키에서 IKEv2로

`v1.2`까지는 `ip xfrm state add` 명령을 방향별로 직접 실행해 고정 SPI(`0x1001`, `0x1002`)와 임의 키를 양쪽 커널에 넣었습니다. ESP 동작 자체를 확인하기에는 충분했지만, 키가 고정되어 교체할 수 없고 상대방 인증 절차가 없으며 SA가 사라졌을 때 재협상할 주체가 없다는 한계가 있었습니다.

현재 버전에서는 `client`와 `gw`에 strongSwan `charon` 데몬을 각각 띄우고, 설정 파일(`lab/swanctl/client.conf`, `lab/swanctl/gw.conf`)에는 키와 SPI 대신 **인증 방식과 보호 대상 대역**만 적도록 바꿨습니다. 사전공유키(PSK)는 실행 시마다 `/dev/urandom`으로 32바이트를 새로 생성해 `chmod 600` 설정 파일에 주입하며 화면이나 로그에 출력하지 않습니다.

```hcl
connections {
  gw {
    version = 2                                   # IKEv2
    local_addrs  = 10.0.1.2
    remote_addrs = 10.0.1.1
    proposals = aes256gcm16-prfsha256-x25519      # IKE SA 보호(AES-GCM) + 키 교환(X25519)
    mobike = no                                   # UDP 500 고정
    local {                                       # 사전공유키(PSK)로 서로 인증
      auth = psk
      id = client
    }
    remote {
      auth = psk
      id = gw
    }
    children {
      inside {
        mode = tunnel
        local_ts  = 10.9.0.2/32                   # 터널 안 주소
        remote_ts = 10.0.2.0/23                   # 보호 대역
        esp_proposals = aes128gcm16-x25519        # ESP: AES-GCM, 키 교체 시 PFS
        replay_window = 32
        start_action = trap                       # 정책 선설치: SA 없으면 폐기
      }
    }
  }
}
```

![그림 3. 수동 키(v1.2까지) vs IKEv2 키 협상 순서 비교](diagrams/03_manual_vs_ike.svg)

*그림 3. 수동 키 방식과 IKEv2 방식의 SA 설치 흐름 비교. 패킷 암호화는 두 방식 모두 리눅스 커널(xfrm)이 수행하며, IKE는 SA를 협상해 커널에 넣는 과정만 담당한다.*

| 항목 | 수동 키 (`v1.2`까지) | IKEv2 (현재) |
| --- | --- | --- |
| SA 설치 주체 | 스크립트가 `ip xfrm state add` 4회 실행 | 양쪽 `charon` 데몬이 협상 후 커널에 설치 |
| 암호화 키 | 스크립트가 생성한 값을 양쪽에 복사 | X25519 키 교환으로 각자 계산 (키 미전송) |
| SPI | 고정 (`0x1001`, `0x1002`) | 협상·교체 시마다 동적 생성 |
| 상대 인증 | 없음 | 사전공유키(PSK) 상호 인증 |
| 키 교체 (rekey) | 불가 | `swanctl --rekey`로 무중단 교체 (PFS) |
| 보안 정책 (SP) | 스크립트가 `ip xfrm policy add` 4회 실행 | 데몬이 `local_ts`, `remote_ts` 기준으로 설치 |

IKEv2로 전환한 뒤에도 실제 패킷 암호화와 `nftables` 접근제어 계층은 변하지 않았기 때문에, 기존 연결 매트릭스·카운터·차단 로그 검증 코드는 수정 없이 그대로 통과했습니다.

### 2.4 한 호스트에서 IKE 데몬 두 개 격리하기

strongSwan은 설정 경로(`/etc/strongswan.conf`, `/etc/swanctl`)와 제어 소켓·PID 경로(`/run`)가 고정되어 있어, 별도 처리 없이는 한 호스트에서 `client`와 `gw` 데몬을 동시에 띄울 수 없습니다. 이를 해결하기 위해 두 가지 리눅스 격리 기능을 조합했습니다(`lab/setup.sh`, `lab/sw.sh`).

- **`/etc` 격리**: `ip netns exec <ns>` 실행 시 `/etc/netns/<ns>/` 아래 파일이 자동으로 `/etc/`에 바인드 마운트되는 기능을 이용해 네임스페이스별 `strongswan.conf`와 `swanctl.conf`를 분리했습니다.
- **`/run` 격리**: 데몬을 시작할 때와 `swanctl` 제어 명령을 보낼 때(`lab/sw.sh`) 호스트의 `/tmp/ipsec-gateway-lab/<ns>` 디렉터리를 네임스페이스 내부 `/run`에 `mount --bind`해 소켓 충돌을 막았습니다.

## 3. 핵심 실험: 장애, 공격, 그리고 쿠버네티스 비교

### 3.1 키 교체(rekey)와 장애 실험 4종 `[로컬 실습 검증]` `[CI 검증]`

VPN 운영에서 가장 치명적인 사고는 터널이 끊겼는데도 패킷이 평문으로 외부망에 전송되는 상황입니다. 먼저 정상 상태에서 `swanctl --rekey`로 키 교체를 검증한 뒤, 의도적으로 네 가지 장애 상황을 만들어 평문 유출 여부를 확인했습니다.

#### 키 교체(rekey) 결과

| 항목 | 실측 결과 (로컬 Docker 기준) |
| --- | --- |
| IKE SA 상태 (`out/ike_sas.txt`) | `client`, `gw` 모두 `ESTABLISHED` (`AES_GCM_16-256/PRF_HMAC_SHA2_256/CURVE_25519`) |
| 초기 협상 SPI (양쪽 일치) | `0xc2cbe4f8`, `0xc5236144` |
| `rekey` 후 신규 SPI (`out/summary.md`) | `0xc9300359`, `0xc99f880f` |
| 교체 직후 요청 결과 | `ALLOW` (통신 단절 없음) |
| 외부망 캡처 (`out/rekey_wan.txt`) | IKE 메시지 4개(`child_sa` 2건 + 이전 SA 삭제 `inf2` 2건), 평문 0건 |

```text
IP 10.0.1.2.500 > 10.0.1.1.500: isakmp: child_sa  child_sa[I]
IP 10.0.1.1.500 > 10.0.1.2.500: isakmp: child_sa  child_sa[R]
IP 10.0.1.2.500 > 10.0.1.1.500: isakmp: child_sa  inf2[I]
IP 10.0.1.1.500 > 10.0.1.2.500: isakmp: child_sa  inf2[R]
```

#### 장애 실험 4종 (a → b → c → d)

![그림 4. 장애 실험 4종 흐름](diagrams/04_failure_cases.svg)

*그림 4. 터널 장애 시나리오 4종의 패킷 처리 흐름. (a)(b)(d) 모두 평문 유출 없이 차단(fail-closed)되었고, (c)는 trap 정책에 의해 재협상 후 2초 안에 복구되었다.*

| 시나리오 | 요청 결과 | 외부망 ESP | 외부망 평문 | `app` 도착 | 커널·데몬 관측 내용 |
| --- | --- | --- | --- | --- | --- |
| (a) 게이트웨이 커널 SA 삭제 | `DROP` | 2 | 0 | 0 | `gw`에서 복호화 SA 부재로 폐기 (`XfrmInNoStates=2`) |
| (b) 클라이언트 커널 SA도 삭제 | `DROP` | 0 | 0 | 0 | `client`에서 송신 차단 (`XfrmOutNoStates=6`), 데몬은 SA 존재로 오인 |
| (c) IKE SA 종료 후 재요청 | `ALLOW` | 12 | 0 | 7 | 외부망 IKE 메시지 4개(재협상), 2초 내 요청 성공 |
| (d) 클라이언트 PSK 불일치 | `DROP` | 0 | 0 | 0 | 외부망 IKE 메시지 4개, `out/ike_*.log`에 `AUTHENTICATION_FAILED` 1건 |

*(로컬 Docker 실행 값. GitHub Actions에서는 (c)의 `app` 도착이 6건이었으며 통과 조건은 모두 동일함)*

이 실험에서 확인한 핵심 포인트는 두 가지입니다.

1. **`start_action = trap`의 역할 `[로컬 수동 검증]`**: CI 워크플로에는 포함하지 않았지만, 로컬에서 `client.conf`의 `start_action = trap`을 빼고 실행하면 (c) 직후와 (d) PSK 불일치 상황에서 보안 정책(SP)이 없어 요청이 **평문으로 외부망에 2개씩 유출**되며 검사가 `RESULT: FAIL`로 끝납니다. 게이트웨이가 `deny_no_tunnel`로 막더라도 외부망에서는 이미 평문이 노출된 뒤입니다.
2. **데몬 상태와 커널 상태의 불일치**: (a)(b)처럼 커널의 SA만 지워진 경우, IKE 데몬은 자신이 넣은 SA가 사라졌다는 사실을 알지 못해 자동 복구하지 못합니다. 반면 사용자 입장에서는 단순한 2초 시간 초과로만 보이므로, 운영 환경에서는 `/proc/net/xfrm_stat`과 데몬 로그(`out/ike_*.log`)를 함께 감시해야 합니다.

### 3.2 ARP 스푸핑 공격과 정적 ARP 방어 `[직접 작성]` `[로컬 실습 검증]` `[CI 검증]`

ARP는 2계층 프로토콜이므로 IPsec의 보호 대상이 아니며, 외부망 캡처 앞단에 평문으로 그대로 보입니다. 외부망 브리지(`br0`)에 `attacker`(`10.0.1.3`)를 연결하고, 직접 작성한 공격 스크립트(`arp_spoof_start`, `arp_spoof_stop`, `arpspoof` 활용)로 `client`와 `gw` 양쪽의 ARP 캐시를 변조해 중간자(MITM) 위치에 끼어들었을 때 어떤 데이터가 노출되는지 확인했습니다.

![그림 5. ARP 스푸핑 공격 및 정적 ARP 방어 흐름](diagrams/05_arp_spoofing.svg)

*그림 5. 외부망 ARP 스푸핑 실험 흐름. 경로 탈취에 성공해도 IPsec 터널 내부 평문은 노출되지 않았으며, 정적 ARP 적용 시 캐시 변조 자체가 차단되었다.*

| 검증 항목 | 관측 결과 (로컬 Docker 기준) | 해석 |
| --- | --- | --- |
| `client` ARP 캐시 (`10.0.1.1`) | 공격자 MAC으로 변경 | 경로 탈취(MITM) 성공 |
| 터널 요청 (`10.9.0.2 → app:8080`) | `ALLOW` | 공격자(`ip_forward=1`)를 경유해 통신 유지 |
| 공격자가 캡처한 ESP 패킷 | 26개 | 실제 트래픽이 공격자 인터페이스(`atk0`)를 통과함 |
| 공격자가 본 터널 안 주소·포트·HTTP | **0건** | 경로가 탈취되어도 기밀성 유지 |
| 대조군 (터널 없는 요청) 평문 노출 | 1개 | IPsec이 없으면 목적지 주소·포트가 그대로 노출 |
| 정적 ARP(`permanent`) 적용 후 재공격 | 캐시 유지 | 위조 ARP 응답을 무시해 경로 탈취 자체를 차단 |

실험 결과를 기밀성·무결성·가용성(CIA 3요소) 관점으로 정리하면 다음과 같습니다.

- **기밀성**: 경로가 탈취된 상황에서도 터널 내부 평문은 0건으로 유지되었습니다. 다만 트래픽의 존재 여부는 드러납니다.
- **무결성·재전송 방지**: ESP ICV와 replay window로 보호하도록 설계했으며, 실제 변조·재전송 공격 테스트는 5장의 향후 과제로 분리했습니다.
- **가용성**: L2 경로를 탈취한 공격자가 패킷을 드롭할 위협은 남으며, 정적 ARP로 캐시 변조 자체를 차단해 완화합니다. 이번 실험에서는 `client` 캐시에 적용해 확인했습니다.

### 3.3 비교 실험: 쿠버네티스 노드 간 투명 암호화 (Cilium IPsec) `[로컬 실습 검증]` `[CI 검증]`

게이트웨이형 VPN과 같은 리눅스 커널 기능(`xfrm`, ESP)을 쿠버네티스에서는 Cilium이 **노드와 노드 사이**에 투명하게 적용합니다. `kind` 2노드 클러스터(`control-plane`, `worker`)에 Cilium 1.20.1을 IPsec 활성화 상태로 설치하고, 파드 4개(`client-remote`, `other`, `client-local`, `app`)와 `CiliumNetworkPolicy` 1개(`role=client → role=app:8080`만 허용)를 배포해 같은 질문을 검증했습니다(`run-cilium.sh`, `cilium/check.sh`).

![그림 6. 게이트웨이형 IPsec vs 쿠버네티스(Cilium) 노드 간 투명 암호화 비교](diagrams/06_gw_vs_cilium.svg)

*그림 6. 게이트웨이형 IPsec과 Cilium 노드 간 투명 암호화의 보호 구간 차이. Cilium은 노드를 벗어나는 구간만 암호화하며 동일 노드 내부 통신은 평문으로 전달한다.*

노드 간에는 실습과 무관한 클러스터 트래픽도 ESP로 오가기 때문에, 요청 경로에 실행마다 고유한 마커 문자열(`/cross-…`, `/same-…`)을 넣어 어느 지점에서 평문으로 보이는지 추적했습니다.

#### 패킷 캡처 및 연결 매트릭스 결과

| 요청 경로 | 노드 간(`eth0`) ESP | 노드 간 평문 노출 | 노드 내부 평문 확인 | 연결 결과 |
| --- | --- | --- | --- | --- |
| 다른 노드 (`client-remote → app:8080`) | 6 | 0 | 4 | `ALLOW` |
| 같은 노드 (`client-local → app:8080`) | 0 | 0 | 4 | `ALLOW` |
| 허용 외 포트 (`client → app:9090`, 포트 오픈) | — | — | — | `DROP` |
| 허용 외 파드 (`other → app:8080`) | — | — | — | `DROP` |

*(로컬 macOS Docker Desktop, kind v0.33.0, Cilium 1.20.1 실행 값. GitHub Actions `cilium.yml`에서도 동일한 검사 조건 통과)*

다른 노드로 향한 요청은 송신 노드 `eth0`에서 `172.18.0.2 > 172.18.0.3: ESP(spi=0x00000003,…)`으로만 보였고, 수신 노드 내부에서는 복호화된 `10.244.0.123 > 10.244.1.94.8080`과 `GET /cross-…`가 확인되었습니다. 반면 같은 노드 안의 `client-local → app` 요청은 `eth0`를 거치지 않고 파드 veth(`lxc…`)에서 평문으로 전달되었습니다. `worker` 노드의 SA는 노드 IP 쌍과 파드 대역 기준 4개뿐이었고, 개별 파드 주소별 SA는 생성되지 않았습니다.

#### 네거티브 테스트 `[로컬 수동 검증]`

검사가 항상 통과하는 형태가 아닌지 확인하기 위해 로컬에서 두 가지 오류 구성을 주입했고, 둘 다 `RESULT: FAIL`(종료 코드 1)로 실패했습니다.

| 의도적 오류 구성 | 암호화 검사 | 연결 매트릭스 | 차단 기록 (`Policy denied`) |
| --- | --- | --- | --- |
| IPsec 끄고 설치 (`ENCRYPT=0 ./run-cilium.sh`) | **실패** (`Disabled`, ESP 0건, 평문 7건) | 4건 모두 통과 | 정상 증가 (`0 → 4`) |
| 정책 삭제 후 검사 (`kubectl delete -f cilium/policy.yaml`) | 통과 | **실패** (`:9090`, `other` 모두 `ALLOW`) | **실패** (`8 → 8`, 증가 없음) |

암호화를 꺼도 접근통제는 그대로 동작하고, 접근통제를 지워도 암호화는 유지되었습니다. 게이트웨이형에서 확인한 "암호화와 접근제어의 분리"가 쿠버네티스 환경에서도 동일하게 성립합니다.

#### 게이트웨이형과 Cilium IPsec 비교

| 비교 항목 | 게이트웨이형 (`run.sh`) | 노드 간 투명 암호화 (`run-cilium.sh`) |
| --- | --- | --- |
| 암호화 구간 | 사용자 단말 ↔ 게이트웨이 | 노드 ↔ 노드 |
| 암호화 인지 주체 | 단말에 SA·SP·터널 주소 필요 | 파드는 인지하지 못함 (노드 커널 처리) |
| SA·키 관리 주체 | 양측 IKE 데몬(strongSwan)이 PSK 인증 후 협상 | Secret 1개로 Cilium 에이전트가 노드에 SA 설치 |
| SPI | 방향별 상이, 협상·교체 시마다 변경 | 양방향 `0x00000003` (Secret 키 번호) |
| 암호화되지 않는 경로 | 비터널 요청은 게이트웨이에서 `DROP` | 동일 노드 파드 간 통신은 평문 `ALLOW` |
| 접근제어 위치·기준 | 게이트웨이 `nftables` / 터널 내부 IP(`10.9.0.2`) | 수신 파드 노드의 Cilium 정책 / 파드 라벨(`role=client`) |
| 차단 기록 | `nftables` 이유별 카운터 + `nflog` 패킷 로그 | Cilium 메트릭(`cilium_drop_count_total`) |

가장 큰 차이는 **암호화되지 않는 경로를 다루는 목적**입니다. 게이트웨이형은 터널을 거치지 않은 외부 유입 자체를 막아야 하므로 비터널 패킷을 차단하지만, Cilium 투명 암호화는 노드 밖 구간 도청 방지가 목적이므로 같은 노드 안의 통신은 평문으로 허용합니다.

## 4. 검증 결과와 트러블슈팅

### 4.1 자동화 검증 매트릭스와 차단 로그 대조 `[로컬 실습 검증]` `[CI 검증]`

`run.sh`는 허용 쌍과 차단 쌍을 함께 검사하며, 하나라도 기대값과 다르면 실패 상태(`FAIL=1`)를 기록한 뒤 전체 검사를 끝까지 수행하고 마지막에 종료 코드 1(`exit "$FAIL"`)로 마칩니다. 허용 쌍만 검사하면 전체 허용 상태를 놓치고, 차단 쌍만 검사하면 전체 차단 상태를 놓치기 때문입니다.

| 검사 항목 | 기대 결과 | 실제 결과 |
| --- | --- | --- |
| IKE 협상 및 커널 SA | 양측 `ESTABLISHED`, 방향별 SA 1개씩, SPI 일치 | 통과 |
| 외부망(`net: br0`) 캡처 | ESP 존재, 내부 주소(`10.9.0.2`)·포트(`8080`) 0건 | 통과 |
| 게이트웨이 내부(`gw-app`) 캡처 | 복호화된 HTTP 요청 확인 | 통과 |
| 터널 → `app:8080` | `ALLOW` | `ALLOW` |
| 터널 → `app:22` (허용 외 포트) | `DROP` | `DROP` |
| 터널 → `db:5432` (허용 외 서버, 포트 오픈) | `DROP` | `DROP` |
| 터널 없이 → `app:8080` | `DROP` | `DROP` |
| 차단 카운터 ↔ `nflog` 로그 줄 수 | 이유별 카운터 > 0, 로그 줄 수 일치, 허용 요청 0줄 | 통과 |

#### 카운터와 `nflog` 패킷 로그 대조 결과

| 차단 이유 | `nftables` 카운터 | 로그 줄 수 | 기록된 패킷 요약 (`out/drop_*.txt`) |
| --- | --- | --- | --- |
| `deny_no_tunnel` (그룹 1) | 2 | 2 | `10.0.1.2 → 10.0.2.10:8080` (`Flags [S]`) |
| `deny_not_allowed` (그룹 2) | 4 | 4 | `10.9.0.2 → 10.0.2.10:22`, `10.9.0.2 → 10.0.3.20:5432` |
| 허용 요청 (`10.9.0.2 → 10.0.2.10:8080`) | — | 0 | 기록 없음 |

*(로컬 Docker와 GitHub Actions에서 동일한 값. 2초 타임아웃 동안 TCP SYN 재전송이 1회 발생하므로 차단 1건이 패킷 로그 2줄로 기록됨)*

```text
# out/drop_not_allowed.txt — 터널로 들어왔지만 허용 목록에 없는 목적지
10.9.0.2.46754 > 10.0.2.10.22: Flags [S]
10.9.0.2.50696 > 10.0.3.20.5432: Flags [S]

# out/drop_no_tunnel.txt — IPsec이 적용되지 않은 패킷
10.0.1.2.55318 > 10.0.2.10.8080: Flags [S]
```

*(시각과 TCP 옵션은 생략했으며, 출발지 포트 번호는 실행마다 달라짐)*

![그림 7. 게이트웨이 정책 판정 및 이유별 차단 기록 흐름](diagrams/07_nft_policy_flow.svg)

*그림 7. 게이트웨이 nftables forward 체인의 패킷 판정과 이유별 nflog 기록 흐름.*

### 4.2 구현 과정에서 바로잡은 판단 두 가지

실습을 만들고 검증 스크립트를 다듬는 과정에서 두 가지 설계 오류를 직접 발견해 수정했습니다.

#### 1) 닫힌 포트로는 정책 차단을 검증할 수 없다

초기 테스트에서는 `터널 → app:22`가 실패하면 정책이 차단했다고 간주했습니다. 하지만 `app`에는 22번 포트를 여는 서비스 자체가 없었기 때문에, `nftables` 정책이 전혀 없는 상태에서도 연결은 실패로 처리되었습니다.

차단 대상 서버인 `db:5432`에는 최초 구성부터 실제 HTTP 리스너를 띄워 두었고, 여기에 더해 테스트 스크립트의 판정을 단순 성공/실패가 아니라 **`ALLOW`(응답 수신) / `DROP`(시간 초과, 정책 폐기) / `REFUSED`(RST 수신, 닫힌 포트)** 세 가지로 나누어 오직 `DROP`일 때만 차단 검사를 통과하도록 고쳤습니다.

#### 2) 수신 측 인터페이스에서 캡처하면 복호화된 평문이 함께 찍힌다

처음에는 게이트웨이의 외부 인터페이스(`gw-wan`)에서 `tcpdump`를 걸어 암호화 여부를 검증했습니다. 그런데 ESP 패킷 바로 다음 줄에 `10.9.0.2 > 10.0.2.10.8080` 평문 SYN이 찍히면서 "외부망 평문 노출 0건" 검사가 실패했습니다.

![그림 8. 패킷 캡처 위치에 따른 관측 결과 비교 (gw-wan vs net: br0)](diagrams/08_capture_point.svg)

*그림 8. 리눅스 xfrm 복호화 재주입 동작과 캡처 지점의 차이. 전송 구간의 암호화 여부를 정확히 보려면 종단 인터페이스가 아닌 중간 브리지(net)에서 캡처해야 한다.*

원인은 암호화 누락이 아니라 리눅스 커널의 `xfrm` 처리 방식이었습니다. 리눅스는 수신한 ESP 패킷을 복호화한 뒤, 꺼낸 원본 IP 패킷을 같은 수신 인터페이스로 다시 들어온 것처럼 네트워크 스택에 재주입합니다. 따라서 수신 측 종단에서 캡처하면 암호문과 복호화된 평문이 둘 다 기록됩니다. 전송 구간의 실제 패킷을 제3자 관점으로 보려면 양 끝이 아닌 중간 지점이 필요했고, 이를 위해 `client`와 `gw` 사이에 `net` 네임스페이스(브리지 `br0`)를 추가해 캡처 지점을 분리했습니다.

## 5. 한계와 다음 단계

### 5.1 현재 실습의 한계

이 프로젝트는 로컬 단일 호스트의 네임스페이스와 2노드 `kind` 클러스터에서 동작 원리를 검증하는 데 초점을 맞추었기 때문에, 실제 운영 환경과 비교해 다음 항목들이 빠져 있습니다.

| 영역 | 현재 상태 | 운영 환경을 위한 다음 단계 |
| --- | --- | --- |
| 인증 방식 | 사전공유키(PSK) 1종, 터널 내부 IP로 사용자 식별 | X.509 인증서 기반 상호 인증 및 EAP 사용자별 인증 도입 |
| 키 교체와 복구 | 수동 `swanctl --rekey` 1회 검증, 커널 SA 단독 삭제 시 자동 복구 안 됨 | 수명 기반 자동 rekey·IKE SA 교체, DPD(Dead Peer Detection) 및 `xfrm_stat` 모니터링 |
| 고가용성·네트워크 | 단일 게이트웨이, 단일 호스트 내 veth 연결 | 게이트웨이 이중화(VRRP/Failover), 실제 NAT-T(UDP 4500)·MTU·단편화 검증 |
| 로그 운영 | 실행 중 `tcpdump -i nflog` 파일 저장 | `ulogd2` 등 수집 데몬 연동, 로그 보존 정책, `limit rate` 속도 제한 적용 |
| L2 방어·무결성 | 정적 ARP만 실험, 변조·재전송 공격은 미실험 | 스위치 DAI·MACsec 검토, 공격자 패킷 변조·재전송 시 ESP ICV/replay window 차단 실험 |
| Cilium 비교 범위 | 송신 노드 `eth0` egress 캡처, SA 삭제·rekey 미실험, 지연 미측정 | 중간 브리지 캡처, Cilium 키 교체 절차 검증, 암호화 전후 지연·처리량(p50/p99) 측정 |
| 인프라 코드화 (IaC) | 셸 스크립트(`setup.sh`) 기반 로컬 네임스페이스 조립 | Terraform·Ansible 등 IaC 기반으로 클라우드·VM 환경에 동일 토폴로지와 정책을 선언적으로 배포 (진행 예정) |

### 5.2 AI 도구 활용 및 본인 기여 범위

- **AI 도구 활용**: 셸 스크립트와 문서 초안은 AI 도구(Claude Code)로 작성했습니다.
- **직접 수행한 부분**: 전체 실습 범위와 7가지 검증 질문 설계, `ALLOW / DROP / REFUSED` 기반의 검사 기준 수립, ARP 스푸핑 공격 스크립트(`arpspoof` 활용) 작성, 그리고 로컬(Docker) 및 GitHub Actions 환경에서의 실행·결과 검증을 직접 수행했습니다.

## 부록

### A. 프로젝트 파일 구조

```text
ipsec-gateway-lab/
├── .github/workflows/
│   ├── lab.yml               # 게이트웨이형 전체 자동 검증 워크플로
│   └── cilium.yml            # Cilium 2노드 비교 자동 검증 워크플로
├── .gitignore
├── Dockerfile                # macOS/로컬 재현용 이미지
├── README.md                 # 실습 설명 및 전체 결과 요약
├── run.sh                    # 게이트웨이형 실행 + 14개 항목 자동 검증
├── run-cilium.sh             # Cilium 2노드 클러스터 생성·검증·정리
├── lab/
│   ├── setup.sh              # 네임스페이스 6개, 라우팅, strongSwan, nftables 구성
│   ├── teardown.sh           # 네임스페이스·임시 파일 정리
│   ├── sw.sh                 # 네임스페이스별 /run 마운트 swanctl 래퍼
│   ├── policy.nft            # 기본 거부 + 명시 허용 + 이유별 nflog 규칙
│   └── swanctl/
│       ├── client.conf       # 클라이언트 IKEv2 설정 (start_action = trap)
│       └── gw.conf           # 게이트웨이 IKEv2 설정
├── docs/
│   ├── portfolio.md          # 포트폴리오 본문 (PDF 빌드용 원본)
│   ├── diagrams/
│   │   ├── 01_topology.mmd / .svg ~ 08_capture_point.mmd / .svg  # 그림 1~8
│   │   └── mermaid.json      # 그림 색·글꼴·간격 설정
│   └── build/
│       ├── build.sh          # HTML 빌드 및 배포용 ZIP 조립
│       ├── render_figures.sh # .mmd -> .svg 렌더링
│       ├── cover.html        # 표지
│       └── print.css         # 인쇄용 스타일
└── cilium/
    ├── kind.yaml             # 2노드 kind 클러스터 설정
    ├── env.sh                # 클러스터·버전 공통 변수
    ├── up.sh / down.sh       # Cilium IPsec 설치(Secret 생성 포함) 및 정리
    ├── workloads.yaml        # client-remote, client-local, other, app 파드
    ├── policy.yaml           # CiliumNetworkPolicy (role=client -> app:8080)
    └── check.sh              # 마커 문자열 캡처·매트릭스·Policy denied 검증
```

### B. 재현 방법 요약

**1. 게이트웨이형 실습 (`run.sh`)**

리눅스(root)에서 직접 실행하거나, macOS에서는 제공된 `Dockerfile`로 이미지를 빌드한 뒤 실행합니다.

```bash
# 리눅스 직접 실행
sudo ./run.sh

# macOS (Docker)
docker build -t ipsec-lab-dev .
docker run --rm --privileged -v "$PWD":/lab -w /lab ipsec-lab-dev ./run.sh
```

**2. 쿠버네티스 Cilium IPsec 비교 (`run-cilium.sh`)**

`docker`, `kind`, `kubectl`, `cilium` CLI가 필요하며 root 권한은 필요하지 않습니다. 실행 전 Docker 여유 메모리(기본 3000MiB)를 확인하고 전용 `kubeconfig`를 사용합니다.

```bash
# 전체 실행 후 클러스터 자동 삭제
./run-cilium.sh

# 네거티브 테스트 (IPsec 비활성화 -> RESULT: FAIL 확인)
ENCRYPT=0 ./run-cilium.sh
```

### C. 주요 증거 파일 지도 (`out/`, `out-cilium/`)

| 실행 결과 파일 | 확인 내용 | 본문 참조 |
| --- | --- | --- |
| `out/ike_sas.txt` | 초기 협상 완료 후 양측 IKEv2 `ESTABLISHED` 상태 및 알고리즘·SPI | 0장, 1.3, 3.1 |
| `out/ike_rekey.txt`, `out/rekey_wan.txt` | `swanctl --rekey` 명령 성공 메시지 및 외부망 IKE 메시지·새 SPI의 ESP(평문 0건) | 0장, 3.1 |
| `out/drop_no_tunnel.txt`, `out/drop_not_allowed.txt` | 이유별 `nflog` 차단 패킷 로그 (`nftables` 카운터와 줄 수 일치) | 0장, 1.3, 2.2, 4.1 |
| `out/ike_*.log` | 장애 실험 (d)의 `AUTHENTICATION_FAILED` 인증 거부 기록 | 0장, 3.1 |
| GitHub Actions Summary (`out/summary.md`) | 검사 영역별 통과/실패 7행 요약 표 및 전체 실행 결과 화면 | 0장, 3.1, 3.2, 4.1 |
| `evidence` 아티팩트 (`out/` 전체) | 매트릭스, 패킷 캡처, 카운터, ARP·장애 실험 원본 로그 묶음 | 0장, 3.1, 3.2, 4.1 |
| `out-cilium/` | 노드 간 `eth0` ESP 캡처, 노드 내부 마커 평문 캡처, `Policy denied` 메트릭 | 0장, 3.3 |

### D. 참고 자료

- Linux Kernel Documentation: XFRM (IPsec) subsystem, `ip-xfrm(8)`, `nft(8)`
- strongSwan Documentation: `swanctl.conf(5)` (`start_action = trap`, IKEv2 `proposals`, `esp_proposals`)
- Cilium Documentation (1.20): IPsec Transparent Encryption, `CiliumNetworkPolicy`
- RFC 4303 (IP Encapsulating Security Payload), RFC 7296 (Internet Key Exchange Protocol Version 2)