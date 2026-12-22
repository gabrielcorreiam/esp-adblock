# ESP AdBlock

Um ESP32 que bloqueia anúncios e rastreadores para a rede da casa inteira. Ele funciona como servidor DNS: celulares, TVs e computadores perguntam a ele o endereço de cada site, e os domínios de anúncio recebem uma resposta vazia.

*An ESP32 DNS server that blocks ads and trackers for a whole home network, with a local web dashboard.*

```mermaid
flowchart LR
    A[Celular, TV ou PC] -->|consulta DNS| B{ESP32}
    B -->|está na lista| C[responde 0.0.0.0]
    B -->|está no cache| D[responde na hora]
    B -->|não conhece| E[1.1.1.1 ou 9.9.9.9]
```

## O desafio

A lista tem cerca de 208 mil domínios, e o ESP32 tem pouca RAM. Guardar os nomes em memória não era viável.

- **Lista compacta:** cada domínio vira um hash FNV-1a de 48 bits, com 6 bytes. A lista inteira ocupa 1,2 MB.
- **Busca direto na flash:** a partição é mapeada em memória e percorrida por busca binária, em cerca de 18 comparações por nome.
- **Subdomínios:** para `a.b.ads.com`, o firmware também testa `b.ads.com` e `ads.com`.
- **Cache:** 128 respostas, respeitando o TTL até o máximo de 1 hora.
- **Servidor reserva:** se 1.1.1.1 não responder em 1,2 s, a consulta vai para 9.9.9.9.

## Painel

Em `http://adblock.local` dá para ver as consultas ao vivo, os domínios mais bloqueados e os aparelhos da rede. Também dá para liberar um domínio, pausar o bloqueio e atualizar a lista.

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

## Limitações

- Não bloqueia anúncios do YouTube, Instagram, Facebook ou TikTok, que vêm dos mesmos servidores do conteúdo.
- Aparelhos com DNS privado ou DNS seguro ligado ignoram o filtro.
- Se o modem distribuir DNS por IPv6, alguns aparelhos podem usar esse caminho.
- Hashes de 48 bits podem colidir, embora seja raro. Nesse caso, libere o domínio pelo painel.
- O painel não tem senha. Use só em uma rede de confiança.

## Organização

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
