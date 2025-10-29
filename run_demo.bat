@echo off
echo ======================================================================
echo   DEMO: Diffie-Hellman + Atacante Monitorando
echo ======================================================================
echo.
echo Abrindo 3 terminais na ordem correta:
echo   1. Atacante (escuta passiva)
echo   2. Bob (aguarda Alice)
echo   3. Alice (inicia comunicacao)
echo.
echo IMPORTANTE: Pressione Ctrl+C no terminal do Atacante para ver o resumo!
echo.
pause

REM Terminal 1: Atacante (em nova janela)
echo [1/3] Abrindo Atacante...
start "ATACANTE - Monitoramento Passivo" cmd /k "python main.py --role atacante"
timeout /t 2 /nobreak >nul

REM Terminal 2: Bob (em nova janela)
echo [2/3] Abrindo Bob...
start "BOB - Receptor" cmd /k "python main.py --role bob"
timeout /t 2 /nobreak >nul

REM Terminal 3: Alice (em nova janela)
echo [3/3] Abrindo Alice...
start "ALICE - Remetente" cmd /k "python main.py --role alice --message Mensagem_ultrassecreta"

echo.
echo ======================================================================
echo   Terminais abertos com sucesso!
echo ======================================================================
echo.
echo O que observar:
echo   - Terminal ATACANTE: captura chaves publicas A e B, textos cifrados
echo   - Terminal BOB: recebe e decifra mensagem de Alice
echo   - Terminal ALICE: envia mensagem cifrada e recebe resposta
echo.
echo Pressione Ctrl+C no ATACANTE para ver a analise completa!
echo.
pause