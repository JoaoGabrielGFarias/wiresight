# WireSight — Monitor de Rede estilo Wireshark por App & Site

**WireSight** é uma aplicação web baseada no **Wireshark (`tshark`)** que captura tráfego de rede ao vivo (ou analisa arquivos `.pcap`/`.pcapng`) e mostra, além dos IPs e portas, **de qual aplicativo local** o tráfego está saindo e **para qual site ou serviço remoto** ele está indo.

Por padrão, o servidor escuta **apenas em localhost (`127.0.0.1:8765`)**.

---

## Como o WireSight identifica App e Site

1. **App local (`/proc`)**: cruza protocolo, IP local e porta local com `/proc/net/tcp|tcp6|udp|udp6` e `/proc/<pid>/fd` para atribuir cada fluxo ao processo local.
2. **Site / Serviço remoto**: combina **TLS/QUIC SNI**, **HTTP Host** e **DNS Snooping** em tempo real (usando o TTL real das respostas DNS até 1 hora), classificando o domínio em uma base de serviços conhecidos.
3. **Captura não-promíscua (`tshark -p`)**: o WireSight executa o `tshark` com `-p` (sem modo promíscuo), capturando **somente o tráfego originado ou destinado ao próprio host**. Isso protege a privacidade e limita o escopo da captura para não coletar pacotes de outros aparelhos na rede local (além de dispensar `CAP_NET_ADMIN`).
4. **Exclusão de autocaptura (`tshark -f`)**: na captura ao vivo, especialmente útil na interface `any`, o WireSight aplica automaticamente o filtro BPF `not (tcp port <PORT> and (host 127.0.0.1 or host ::1))` usando a porta configurada (`PORT`, padrão `8765`), evitando capturar o próprio tráfego HTTP/SSE entre o servidor e a interface web.

---

## Como rodar — Execução Nativa (Recomendado no Desktop)

No desktop Linux, o modo recomendado e com menor superfície de risco é executar o WireSight **nativamente** com seu usuário comum (sem `root` e sem Docker):

1. Instale o `tshark` (habilitando captura para não-superusuários no `dumpcap` durante a instalação) e adicione seu usuário ao grupo `wireshark`:
   ```bash
   sudo usermod -aG wireshark $USER
   ```
2. **Reinicie a sessão** (faça logout/login ou reinicie) para que o novo grupo passe a valer.
3. Inicie o WireSight normalmente como usuário comum:
   ```bash
   python3 -m app.main
   ```
4. Acesse `http://127.0.0.1:8765` no navegador e clique em **Iniciar**.

**O que esperar como usuário comum:**
- O WireSight atribui normalmente os processos pertencentes ao **próprio usuário** (navegadores como Chrome/Firefox, Discord, Steam, VS Code, Spotify, scripts Python/Node etc.).
- Processos de **serviços do sistema** (outros UIDs, como `systemd-resolved` ou daemons do sistema) e processos isolados em **containers** aparecem como `Desconhecido` ou `docker-proxy`, porque o kernel restringe o acesso a `/proc/<pid>/fd` de outros usuários.

### Modo Demo (sem tshark ou permissões de captura)

> **Aviso:** Os dados exibidos no **Modo Demo** são **FICTÍCIOS**, gerados apenas para demonstrar a interface e validar os filtros.

```bash
DEMO_MODE=1 python3 -m app.main
```

Acesse `http://127.0.0.1:8765` (ou inicie sem `DEMO_MODE=1` e clique em **Modo Demo** na interface).

---

## Docker (avançado)

O container existe como opção para ambientes que precisam empacotar o `tshark` isolado, configurado pelo princípio do menor privilégio (`USER wiresight` UID `10001`, todos os bits `setuid`/`setgid` removidos da imagem, `dumpcap` com apenas `cap_net_raw+eip`, sistema de arquivos `read_only: true`, `tmpfs: ["/tmp"]` e `restart: "no"`):

```bash
DEMO_MODE=1 docker compose up --build -d
```

| Permissão / Configuração | Para que serve | Risco |
| --- | --- | --- |
| `network_mode: host` | Permite ao `tshark` enxergar as interfaces reais de rede do host e escutar em `127.0.0.1:8765`. | Remove o isolamento de rede do container; qualquer serviço dentro dele compartilha as interfaces e portas do host. |
| `pid: host` | Permite que o container leia `/proc/<pid>/fd` para correlacionar sockets aos processos locais do host. | Expõe a árvore de processos do host ao container e faz o Docker aplicar `label=disable` automaticamente, fazendo o container rodar **sem confinamento do SELinux** (ele deixa de proteger o container). |
| `NET_RAW` (`cap_net_raw+eip` no `dumpcap`) | Autoriza captura passiva de pacotes em interfaces de rede (`-p`, sem modo promíscuo). | Permite escutar tráfego que entra/sai do host na rede; não concede alteração de rotas/interfaces (`NET_ADMIN` foi removido). |
| `SYS_PTRACE` *(comentado por padrão)* | Junto com `pid: host`, permitiria ler `/proc/<pid>/fd` de processos de outros usuários (ex.: serviços do sistema). | **Alto risco**: combinado com `pid: host`, permite inspecionar a memória de qualquer processo do host. Por padrão fica **desativado**; sem ele, apenas processos do mesmo usuário são atribuídos. |

> **Observação sobre Fedora / SELinux:** Como o `docker-compose.yml` usa `pid: host`, o Docker adiciona `label=disable` automaticamente e o container roda **sem confinamento do SELinux** (não é que o SELinux vá bloquear `/proc` — ele simplesmente não protege o container). Esse é mais um motivo importante para preferir a **execução nativa** no desktop.

> **Por que `no-new-privileges:true` não é usado no Docker:** `PR_SET_NO_NEW_PRIVS` impede o kernel Linux de conceder file capabilities (`cap_net_raw=eip`) ao `/usr/bin/dumpcap` no `execve` quando o WireSight (usuário `wiresight`) executa o `tshark`/`dumpcap` como processo filho, fazendo a captura falhar com `Operation not permitted`. Para compensar, o `Dockerfile` remove os bits `setuid`/`setgid` de todos os binários da imagem (`find / -xdev -perm /6000 -type f -exec chmod a-s {} +`).

---

## Limitações da Atribuição por Processo (`/proc`)

A interface exibe um selo de confiança (`app_confidence`) ao lado de cada app:

- **`exato`**: correspondência exata de `(protocolo, IP local, porta local)` em `/proc/net`.
- **`porta`** *(incerto)*: fallback apenas por `(protocolo, porta local)` quando o IP local não corresponde exatamente (ex.: sockets wildcard).
- **`historico`** *(incerto)*: correspondência vinda do cache curto de 10 segundos para sockets encerrados recentemente (`FIN`/`RST` ou UDP rápido).

Limitações importantes:
- **Sem root**, apenas processos pertencentes ao próprio usuário são legíveis via `/proc/<pid>/fd`; serviços do sistema e outros usuários aparecem como `Desconhecido`.
- **Tráfego de containers** em outro namespace de rede aparece no host como `docker-proxy` / `dockerd` ou `Desconhecido`.
- **Conexões muito curtas** podem abrir e fechar entre duas leituras de `/proc`, ficando sem atribuição.

---

## Por que SNI não é prova de destino

O campo **SNI** (*Server Name Indication*) em handshakes TLS/QUIC é enviado **em texto claro pelo cliente** e **não prova o destino real** da conexão nem é verificado contra certificados pelo WireSight.

O WireSight compara o SNI (normalizado para minúsculas e sem ponto final) contra **todos** os nomes DNS observados para aquele IP dentro da janela de TTL (incluindo domínios pai/subdomínio), preenchendo `sni_check` com 3 estados:

- **`confere`**: o SNI bate com algum nome DNS observado para aquele IP (ou com um pai/subdomínio dele).
- **`divergente`** (exibido como **`SNI ≠ DNS observado`**): houve resposta DNS para o IP, mas nenhum nome bate com o SNI. Esse indicador é **puramente informativo** — divergências acontecem de forma legítima e frequente em **CDNs e IPs compartilhados** (Cloudflare, Google, Akamai), onde vários domínios diferentes usam o mesmo endereço IP.
- **`sem_dns`**: nenhuma resposta DNS foi observada para aquele IP durante a captura.

**Limitações da correlação SNI × DNS:**
- **DoH / DoT (DNS over HTTPS / DNS over TLS)**: consultas DNS criptografadas não aparecem como pacotes DNS padrão (porta 53), resultando em `sem_dns`.
- **ECH (*Encrypted Client Hello*)**: quando o cliente usa ECH, o SNI real vai criptografado e não pode ser extraído pelo `tshark`.
- **Cache prévio e conexões já abertas**: se a resolução DNS ocorreu antes do início da captura (ou ficou no cache do sistema/navegador), também aparecerá como `sem_dns`.

---

## Segurança

Controles aplicados no servidor, no empacotamento e na interface web:

- **Menor privilégio na captura e no container**:
  - `tshark` roda com `-p` (sem modo promíscuo), limitando a captura ao tráfego do próprio host e dispensando `CAP_NET_ADMIN`.
  - Container roda como usuário não-privilegiado `wiresight` (UID `10001`), imagem base fixada (`python:3.12.9-slim-bookworm`), bits `setuid`/`setgid` removidos de toda a imagem, apenas `cap_net_raw+eip` no `dumpcap`, `read_only: true`, `tmpfs: ["/tmp"]`, `SYS_PTRACE` desativado e `restart: "no"`.
- **Bind restrito a localhost**: padrão `127.0.0.1:8765`. Se `HOST` for alterado para outro endereço, um aviso explícito é emitido no início.
- **Proteção contra DNS Rebinding & CSRF**:
  - Qualquer requisição cujo cabeçalho `Host` não seja exatamente `127.0.0.1:<porta>` ou `localhost:<porta>` recebe `403 Forbidden`.
  - Nenhum cabeçalho `Access-Control-Allow-*` (CORS) é enviado.
  - `POST /api/capture/start` exige `Content-Type: application/json` e `POST /api/pcap` exige `Content-Type: application/octet-stream` (caso contrário, `415 Unsupported Media Type`).
- **Prevenção a XSS & CSP estrita**:
  - Toda renderização no front-end usa exclusivamente `document.createElement` + `textContent` (`replaceChildren`), sem `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` nem estilos/scripts inline.
  - Todas as respostas HTTP incluem `Content-Security-Policy`, `X-Content-Type-Options: nosniff` e `Referrer-Policy: no-referrer`.
- **Minimização de segredos capturados**:
  - `app_cmdline` nunca é exposto na API, no SSE nem nos exports JSON/CSV.
  - Parâmetros sensíveis em `http_uri` e `info` (`token`, `key`, `apikey`, `api_key`, `password`, `passwd`, `secret`, `auth`, `sig`) são mascarados como `=***`.
- **DNS reverso (PTR) desativado por padrão**: `RESOLVE_PTR` vem `False` e só ativa com `RESOLVE_PTR=true`, evitando alertar o dono do IP investigado e gerar ruído no DNS.
- **Validação de entradas e limites de recursos**:
  - Interface validada por regex e pela lista real de `tshark -D`.
  - Filtro de exibição `-Y` limitado a 500 caracteres.
  - Stream SSE `/api/stream` limitado a 10 assinantes simultâneos (`503` acima disso).
  - Análise de PCAP executada em streaming linha a linha respeitando `MAX_PACKETS` (padrão `3000`).
  - Aviso automático no stderr caso seja executado como `root` (`UID 0`).

---

## Variáveis de Ambiente

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Endereço de bind do servidor |
| `PORT` | `8765` | Porta HTTP da interface web |
| `DEFAULT_INTERFACE` | `any` | Interface padrão selecionada |
| `MAX_PACKETS` | `3000` | Limite do buffer circular e de importação PCAP |
| `MAX_FLOWS` | `1000` | Máximo de fluxos agregados em memória |
| `PROC_ROOT` | `/proc` | Caminho do procfs Linux |
| `RESOLVE_PTR` | `false` | Ativa lookup PTR somente quando igual a `true` |
| `DEMO_MODE` | `0` | Inicia automaticamente com tráfego demo fictício |
