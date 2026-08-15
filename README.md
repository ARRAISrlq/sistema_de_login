# Guardião

Aplicação Flask local para cadastro, login e recuperação de senha.

## Estrutura

```text
sistema_de_login/
├── data/                 # Banco SQLite local
├── login_app/            # Backend, páginas HTML e arquivos estáticos
│   ├── static/
│   └── templates/
├── tests/                # Testes de integração
├── main.py               # Entrada da aplicação
├── requirements.txt      # Dependências Python
└── README.md
```

## Executar

No PowerShell, dentro desta pasta:

```powershell
.\.venv\Scripts\python.exe main.py
```

Abra `http://127.0.0.1:5000` no navegador.

O ambiente virtual e o Flask já estão instalados. Para recriar o ambiente em
outro computador, instale Python 3.10 ou superior e execute:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

O banco `data/usuarios.db` é criado automaticamente. A chave de sessão local
fica em `instance/secret_key`; ambos estão ignorados pelo Git.

## Testar

```powershell
.\.venv\Scripts\python.exe -m unittest -v tests\test_web.py
```

Em produção, defina `LOGIN_SECRET_KEY`, habilite `SESSION_COOKIE_SECURE=1`, use
HTTPS e execute a aplicação por um servidor WSGI apropriado.
