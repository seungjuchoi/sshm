# SSHM 보안 검토 리포트

**검토 날짜**: 2025-11-07
**검토 대상**: SSHM (SSH Manager) - Go 기반 SSH 호스트 관리 도구
**검토 범위**: 소스 코드 정적 분석

---

## 요약

SSHM 코드베이스에 대한 종합적인 보안 검토를 수행했습니다. 전반적으로 코드는 안전한 설계 원칙을 따르고 있으나, **3개의 중요도 중간 취약점**과 **2개의 낮은 중요도 취약점**이 발견되었습니다.

### 발견된 취약점 요약

| 심각도 | 개수 | 카테고리 |
|--------|------|----------|
| 높음 | 0 | - |
| 중간 | 3 | 파일 권한, SSH 호스트 키 검증 |
| 낮음 | 2 | 입력 검증, 정보 노출 |

---

## 발견 사항

### 🟡 중간 심각도 취약점

#### 1. 백업 디렉토리 권한 설정 취약점

**위치**: `internal/config/ssh.go:122`

**설명**:
```go
if err := os.MkdirAll(backupDir, 0755); err != nil {
    return fmt.Errorf("failed to create backup directory: %w", err)
}
```

백업 디렉토리가 `0755` 권한으로 생성되어 모든 사용자가 읽기 및 실행 가능합니다. 백업 파일 자체는 `0600`으로 보호되지만, 디렉토리 접근 권한이 느슨하면 다른 사용자가 디렉토리를 탐색하고 백업 파일의 존재를 확인할 수 있습니다.

**영향**:
- 정보 노출: 다른 시스템 사용자가 SSH 설정 백업의 존재를 확인 가능
- 낮은 권한 상승 가능성: 파일은 읽을 수 없지만 메타데이터 노출

**권장 사항**:
```go
if err := os.MkdirAll(backupDir, 0700); err != nil {
    return fmt.Errorf("failed to create backup directory: %w", err)
}
```

---

#### 2. 히스토리 파일 마이그레이션 시 권한 취약점

**위치**: `internal/history/history.go:104`

**설명**:
```go
// Write to new location
if err := os.WriteFile(newHistoryPath, data, 0644); err != nil {
    return err
}
```

히스토리 파일 마이그레이션 시 `0644` 권한으로 파일이 생성되어 모든 사용자가 읽을 수 있습니다. 이후 저장 시에는 `0600`을 사용하지만, 마이그레이션된 파일은 세계 읽기 가능 상태로 남습니다.

**영향**:
- 연결 히스토리 정보 노출 (호스트명, 연결 시간, 포트 포워딩 설정)
- 공격자가 사용자의 네트워크 활동 패턴 파악 가능

**권장 사항**:
```go
// Write to new location with secure permissions
if err := os.WriteFile(newHistoryPath, data, 0600); err != nil {
    return err
}
```

---

#### 3. SSH 호스트 키 검증 비활성화 (Ping 기능)

**위치**: `internal/connectivity/ping.go:134`

**설명**:
```go
sshConfig := &ssh.ClientConfig{
    User:            host.User,
    HostKeyCallback: ssh.InsecureIgnoreHostKey(), // For ping purposes only
    Timeout:         time.Second * 2,
}
```

연결성 확인을 위한 SSH 핑 기능에서 호스트 키 검증을 완전히 비활성화합니다. 이는 중간자 공격(MITM)에 취약합니다.

**영향**:
- 중간자 공격 가능: 공격자가 네트워크 트래픽을 가로채고 위조된 SSH 서버로 연결 유도 가능
- 사용자가 악성 서버에 연결 중이라고 착각할 수 있음
- Ping은 인증하지 않지만, 호스트 키 정보는 노출됨

**권장 사항**:
1. 옵션 1: 시스템의 `known_hosts` 파일을 사용하여 호스트 키 검증
```go
hostKeyCallback, err := knownhosts.New(filepath.Join(homeDir, ".ssh/known_hosts"))
if err != nil {
    // Fallback to insecure for ping if no known_hosts exists
    hostKeyCallback = ssh.InsecureIgnoreHostKey()
}
sshConfig := &ssh.ClientConfig{
    User:            host.User,
    HostKeyCallback: hostKeyCallback,
    Timeout:         time.Second * 2,
}
```

2. 옵션 2: TCP 연결만 확인하고 SSH 핸드셰이크는 생략 (현재 이미 TCP 연결은 확인하므로 SSH 부분 제거 고려)

---

### 🟢 낮은 심각도 취약점

#### 4. 포트 포워딩 입력 검증 부족

**위치**: `internal/ui/port_forward_form.go:379-381`

**설명**:
```go
remoteHost := strings.TrimSpace(m.inputs[pfRemoteHostInput].Value())
remotePort := strings.TrimSpace(m.inputs[pfRemotePortInput].Value())
bindAddress := strings.TrimSpace(m.inputs[pfBindAddressInput].Value())
```

포트 포워딩 설정 시 `remoteHost`와 `bindAddress` 값이 공백 제거 외 별도 검증 없이 SSH 명령어에 포함됩니다.

**영향**:
- 낮음: `exec.Command`가 인자를 배열로 받아 셸 인젝션은 불가능
- 하지만 잘못된 형식의 주소로 인한 예측 불가능한 SSH 동작 가능

**현재 상태**:
- `exec.Command("ssh", args...)`를 사용하므로 명령어 인젝션 위험은 없음
- SSH가 잘못된 입력에 대해 오류 처리

**권장 사항**:
입력 검증 추가:
```go
// Validate bind address if provided
if bindAddress != "" {
    if !validation.ValidateIP(bindAddress) && !validation.ValidateHostname(bindAddress) {
        return portForwardSubmitMsg{
            err: fmt.Errorf("invalid bind address format"),
            sshArgs: nil,
        }
    }
}

// Validate remote host for local/remote forwarding
if m.forwardType != DynamicForward && remoteHost != "" {
    if !validation.ValidateIP(remoteHost) && !validation.ValidateHostname(remoteHost) {
        return portForwardSubmitMsg{
            err: fmt.Errorf("invalid remote host format"),
            sshArgs: nil,
        }
    }
}
```

---

#### 5. 키바인딩 설정 파일 권한

**위치**: `internal/config/keybindings.go:116`

**설명**:
```go
return os.WriteFile(configPath, data, 0644)
```

키바인딩 설정 파일이 `0644` 권한으로 생성되어 모든 사용자가 읽을 수 있습니다.

**영향**:
- 매우 낮음: 키바인딩 설정은 민감한 정보를 포함하지 않음
- 하지만 사용자 설정 정보 노출

**권장 사항**:
```go
return os.WriteFile(configPath, data, 0600)
```

---

## 안전하게 구현된 부분 (긍정적 발견)

### ✅ 명령어 인젝션 방어

**위치**: `cmd/root.go:153`, `internal/ui/update.go:349`, `internal/ui/update.go:572-574`

모든 SSH 명령 실행에서 `exec.Command("ssh", args...)`를 사용하여 셸을 거치지 않고 직접 실행합니다. 이는 명령어 인젝션 공격을 효과적으로 방지합니다.

```go
// 안전한 구현
sshCmd = exec.Command("ssh", args...)

// 위험한 구현 (사용하지 않음) ❌
// cmd := exec.Command("sh", "-c", "ssh " + hostName)
```

---

### ✅ 입력 검증

**위치**: `internal/validation/ssh.go`

호스트 추가/편집 시 강력한 입력 검증을 수행합니다:

- **호스트명 검증** (line 44-50): 공백 및 특수 문자 필터링
- **IP 주소 검증** (line 30-32): `net.ParseIP()` 사용
- **포트 검증** (line 35-41): 1-65535 범위 확인
- **호스트네임 검증** (line 14-27): RFC 호환 정규식 사용

```go
func ValidateHostName(name string) bool {
    if len(name) == 0 || len(name) > 50 {
        return false
    }
    // Host name cannot contain whitespace or special SSH config characters
    return !strings.ContainsAny(name, " \t\n\r#")
}
```

---

### ✅ 파일 권한 보호

대부분의 민감한 파일이 적절한 권한으로 보호됩니다:

- SSH 설정 파일: `0600` (소유자만 읽기/쓰기)
- 백업 파일: `0600`
- .ssh 디렉토리: `0700`
- 히스토리 파일 (일반 저장): `0600`

---

### ✅ 순환 Include 방지

**위치**: `internal/config/ssh.go:172-176`

SSH 설정의 Include 지시어 처리 시 순환 참조를 감지하고 방지합니다:

```go
// Check for circular includes
if processedFiles[absPath] {
    return []SSHHost{}, nil // Skip already processed files silently
}
processedFiles[absPath] = true
```

---

### ✅ 자격 증명 미저장

애플리케이션은 SSH 비밀번호나 개인키를 저장하지 않고, 시스템 SSH 에이전트와 키 파일에 인증을 위임합니다. Identity 파일은 경로만 참조합니다.

---

### ✅ 경로 순회 공격 방어

Include 지시어 처리 시 `filepath.Abs()`를 사용하여 절대 경로로 정규화하고, 비 SSH 파일을 필터링합니다 (`internal/config/ssh.go:428-466`).

---

## 권장 사항 우선순위

### 즉시 수정 (중간 심각도)

1. **히스토리 파일 마이그레이션 권한**: `0644` → `0600` 변경
2. **백업 디렉토리 권한**: `0755` → `0700` 변경
3. **SSH 호스트 키 검증**: Ping 시 적절한 호스트 키 검증 구현 또는 SSH 핸드셰이크 제거

### 향후 개선 (낮은 심각도)

4. 포트 포워딩 입력 검증 강화
5. 키바인딩 설정 파일 권한 강화

---

## 보안 모범 사례 검토

### 준수하는 사항 ✅

- ✅ 최소 권한 원칙 (대부분의 파일)
- ✅ 입력 검증
- ✅ 명령어 인젝션 방어
- ✅ 경로 순회 공격 방지
- ✅ 순환 참조 방지
- ✅ 자격 증명 미저장

### 개선이 필요한 사항 ⚠️

- ⚠️ 일부 파일/디렉토리 권한 (백업 디렉토리, 마이그레이션된 히스토리 파일)
- ⚠️ SSH 호스트 키 검증 (Ping 기능)

---

## 결론

SSHM은 전반적으로 보안을 고려하여 설계되었습니다. 발견된 취약점은 모두 수정 가능하며, 심각한 보안 결함은 발견되지 않았습니다.

**주요 강점**:
- 명령어 인젝션 방어가 잘 구현됨
- 강력한 입력 검증
- 대부분의 민감한 데이터 보호

**개선 영역**:
- 파일 권한 일관성 강화
- SSH 연결 보안 개선 (호스트 키 검증)

위 권장 사항을 적용하면 SSHM의 보안 수준이 더욱 향상될 것입니다.

---

## 참고 자료

- OWASP Top 10
- CWE-732: Incorrect Permission Assignment for Critical Resource
- CWE-295: Improper Certificate Validation
- SSH Known Hosts Format: RFC 4253
