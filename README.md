# Subsistema de laboratório e exames

Protótipo local baseado na especificação funcional do projeto. Paciente, recepção e laboratório usam a mesma aplicação, mas o servidor autoriza cada operação por perfil. Os dados iniciais são fictícios.

## Executar no Windows

No PowerShell, nesta pasta:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Abra `http://127.0.0.1:5000`. Na primeira execução, o terminal mostra os usuários de demonstração e uma senha aleatória. A senha fica em `instance\demo-password.txt` para permitir novas execuções; não compartilhe esse arquivo.

Perfis de demonstração:

- `paciente@demo.local`
- `recepcao@demo.local`
- `rh@demo.local`
- `laboratorio.central@demo.local`
- `laboratorio.parceiro@demo.local`

As contas de demonstração usam a senha gerada na primeira execução. O laboratório parceiro recebe uma fila diferente da unidade central.

## Recursos Humanos

O perfil `rh@demo.local` administra contas de recepção e laboratório, incluindo criação, remoção de acesso e redefinição de senha. Contas removidas são desativadas, não apagadas, para preservar auditoria. O RH não consulta exames, pacientes ou resultados, e não pode conceder permissão para validar resultados.

Ao criar uma conta de funcionário, o RH define uma senha temporária. No primeiro acesso, o funcionário precisa trocá-la antes de usar a área de trabalho. Se esquecer a senha, o RH pode definir outra senha temporária; as sessões anteriores são invalidadas.

## Esqueci minha senha

Pacientes podem solicitar um token de recuperação pela tela de entrada. Para esta demonstração local, o token aparece somente no terminal do servidor, não na resposta web; ele expira em 20 minutos e só pode ser usado uma vez. Copie-o para o formulário de redefinição. Funcionários devem solicitar uma nova senha temporária ao RH.

## Controles implementados

- Sessão assinada pelo servidor, senha armazenada com hash e token CSRF nas operações que alteram dados.
- Endpoints da recepção exigem perfil de recepção; endpoints do laboratório exigem perfil de laboratório.
- Endpoints de RH são separados e limitados a gestão de contas de funcionários, sem acesso a dados clínicos.
- O paciente só consulta exames vinculados à própria conta.
- Cada laboratório só consulta e atualiza exames encaminhados à sua unidade; registros de outras unidades respondem como não encontrados.
- A liberação de resultado exige exame concluído e uma conta laboratorial autorizada para validação.
- Registro de alterações relevantes e cabeçalhos básicos de proteção.
- Contas podem ser desativadas sem apagar o histórico; alterações de acesso e senha são auditadas.

## Limites importantes

Este é um protótipo de estudo, executado somente em `127.0.0.1`, com dados fictícios e servidor de desenvolvimento Flask. O envio de recuperação por e-mail não está configurado: os tokens são exibidos no terminal local para a demonstração. Não use dados reais de pacientes nem exponha a aplicação à rede. Uma implantação real exige servidor WSGI, HTTPS, entrega segura de e-mail, banco de dados e backups protegidos, política de retenção, monitoramento, revisão de segurança e adequação à LGPD e às regras profissionais aplicáveis.

Para configurar a senha compartilhada de demonstração antes da primeira execução, defina `DEMO_PASSWORD` no ambiente. Defina também `APP_SECRET_KEY` com um segredo forte para manter sessões entre reinicializações. Em produção, use cookies `Secure` somente sob HTTPS e não use os usuários de demonstração.

## Testes

```powershell
.\.venv\Scripts\python.exe -m unittest
```
