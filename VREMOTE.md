# VRemote

Acesso remoto da Destá Digital Solutions, feito a partir do [RustDesk](https://github.com/rustdesk/rustdesk)
(AGPL-3.0). Este repositório é o código do programa VRemote; a licença continua sendo a AGPL-3.0
(arquivo `LICENCE`), e os créditos do RustDesk ficam mantidos.

## O que muda em relação ao RustDesk

- **Nome, servidor e chave embutidos** (`src/common.rs`, `VREMOTE_CONFIG`): o programa se chama
  VRemote e já vem apontado para o servidor da Destá, sem o usuário precisar configurar nada.
- **Ícones e logotipos** gerados a partir do símbolo do VRemote (`res/`, `flutter/assets/`,
  `flutter/windows/runner/resources/app_icon.ico`, `flutter/macos/Runner/AppIcon.icns`).
- **Nome do app** no Windows (`flutter/windows/runner/Runner.rc`) e no Mac
  (`flutter/macos/Runner/Configs/AppInfo.xcconfig`, `build.py`).
- **Build próprio** em `.github/workflows/vremote.yml`: só Windows x64 e Mac (Apple Silicon e Intel).

## Gerar uma versão

Aba **Actions** → **VRemote: instaladores** → **Run workflow**. Os arquivos saem em *Artifacts*.
