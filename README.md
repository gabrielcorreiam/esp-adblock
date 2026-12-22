# ESP AdBlock

Um ESP32 que barra anúncios e rastreadores na rede de casa. Ele vira o servidor DNS: quando um celular ou uma TV pergunta o endereço de um domínio de anúncio, o ESP32 responde `0.0.0.0` e o anúncio não carrega.

*An ESP32 DNS server that blocks ads and trackers for a whole home network, with a local web dashboard.*

![Painel do ESP AdBlock](imagens/painel.png)

*Painel do firmware aberto com dados de exemplo.*

```mermaid
flowchart LR
    A[Celular, TV ou PC] -->|consulta DNS| B{ESP32}
    B -->|está na lista| C[responde 0.0.0.0]
    B -->|está no cache| D[responde na hora]
    B -->|não conhece| E[1.1.1.1 ou 9.9.9.9]
```

## Como 208 mil domínios cabem em um ESP32

Os nomes em texto não caberiam na RAM. Então cada domínio vira um hash FNV-1a de 48 bits, que ocupa 6 bytes, e a lista inteira fica com 1,2 MB em uma partição da flash.

O firmware mapeia essa partição em memória e faz busca binária direto nela, com cerca de 18 comparações por nome. Para `a.b.ads.com`, ele também testa `b.ads.com` e `ads.com`.

O que não está na lista vai para o 1.1.1.1. Se ele não responder em 1,2 s, a consulta segue para o 9.9.9.9. As últimas 128 respostas ficam em cache, por no máximo 1 hora.

## Painel

O painel fica em `http://adblock.local` e mostra as consultas ao vivo, os domínios mais bloqueados e os aparelhos da rede. Se o bloqueio quebrar algum site, libere o domínio ou pause o filtro por lá.

## Como usar

Você precisa de um ESP32 com 4 MB de flash, do ESP-IDF 6 e do Python 3.

1. Gere a lista de bloqueio, na raiz do projeto:
   ```
   python build_blocklist.py blocklist.bin
   ```
2. Compile e grave, trocando `COM5` pela porta do seu ESP32:
   ```
   cd firmware
   idf.py set-target esp32
   idf.py build
   idf.py -p COM5 flash monitor
   ```
3. No celular, entre na rede `ESP-AdBlock-Setup` (senha padrão `adblock-setup`), abra `http://192.168.4.1` e escolha o Wi-Fi de casa, em 2,4 GHz.
4. No modem, reserve um IP fixo para o ESP32 e use esse IP como DNS primário. Deixe o DNS secundário vazio, senão parte das consultas escapa do filtro.

Para mudar a senha padrão da rede de configuração, use `idf.py menuconfig`, no menu *ESP AdBlock*.

Para atualizar a lista sem regravar o firmware:

```
python build_blocklist.py blocklist.bin --upload http://adblock.local
```

## O que ele não pega

- Não bloqueia anúncios do YouTube, Instagram, Facebook ou TikTok, que vêm dos mesmos servidores do conteúdo.
- Aparelhos com DNS privado ou DNS seguro ligado ignoram o filtro.
- Se o modem distribuir DNS por IPv6, alguns aparelhos podem usar esse caminho.
- Hashes de 48 bits podem colidir, embora seja raro. Nesse caso, libere o domínio pelo painel.
- O painel não tem senha. Use só em uma rede de confiança.

## Onde está cada coisa

| Arquivo | Função |
|---|---|
| `build_blocklist.py` | Baixa as listas e gera o arquivo binário |
| `firmware/main/dns_server.c` | Servidor DNS e cache |
| `firmware/main/blocklist.c` | Busca na flash |
| `firmware/main/allowlist.c` | Domínios liberados |
| `firmware/main/wifi.c` | Wi-Fi e portal de configuração |
| `firmware/main/web.c` | Painel e API |

## Créditos

O script baixa as listas [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) e [StevenBlack/hosts](https://github.com/StevenBlack/hosts), que têm licenças próprias e não são distribuídas aqui.
