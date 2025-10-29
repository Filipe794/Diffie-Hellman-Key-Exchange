# Diffie-Hellman Key Exchange com Cifra de César sobre Multicast

## 👥 Informações do Projeto

**Disciplina:** Criptografia e Segurança da Informação
**Período:** 8º Período  
**Objetivo:** Demonstração educacional de troca de chaves e comunicação segura  
**Integrantes:** Anderson Matheus, Bétanny Alexandra, Filipe Mendes, José Cainan, Laisa Alves

---

## Objetivos

- Implementar protocolo Diffie-Hellman para estabelecimento de chave compartilhada
- Demonstrar comunicação segura usando chave derivada
- Simular ambiente de rede multicast onde atacantes podem espionar
- Ilustrar que atacante passivo não consegue derivar chave secreta mesmo vendo todo tráfego público

---

## Arquitetura do Sistema

### Componentes

```
┌─────────────────────────────────────────────────────────────┐
│                    Grupo Multicast                          │
│                   239.1.1.1:5007                            │
│                                                             │
│  ┌───────────┐      ┌───────────┐      ┌──────────────┐     │
│  │   Alice   │◄────►│    Bob    │      │   Atacante   │     │
│  │ (Sender)  │      │ (Receiver)│      │              │     │
│  └───────────┘      └───────────┘      └──────────────┘     │
│       │                   │                    │            │
│       ├── PUBKEY (A)─────►│                    │            │
│       │◄── PUBKEY (B) ────┤ ◄────────────────► │            │
│       ├── CIPHERTEXT ────►│                    │            │
│       │◄─ CIPHERTEXT ─────┤                    │            │
└─────────────────────────────────────────────────────────────┘
```

### Tecnologias Utilizadas

- **Python**: Linguagem de implementação
- **Multicast UDP**: Protocolo de comunicação em grupo
- **SHA-256**: Key Derivation Function (KDF)
- **Miller-Rabin**: Teste de primalidade probabilístico
- **secrets**: Gerador de números aleatórios criptograficamente seguro

---

## Fundamentos Criptográficos

### Diffie-Hellman Key Exchange

O protocolo Diffie-Hellman permite que duas partes estabeleçam uma chave compartilhada secreta através de um canal público inseguro.

**Parâmetros públicos:**
- `p`: Número primo grande (módulo)
- `g`: Gerador do grupo multiplicativo Z * p

**Processo:**

1. **Alice** gera chave privada `a` e calcula `A = g^a mod p`
2. **Bob** gera chave privada `b` e calcula `B = g^b mod p`
3. Alice e Bob trocam `A` e `B` publicamente
4. **Alice** calcula `K = B^a mod p = g^(ab) mod p`
5. **Bob** calcula `K = A^b mod p = g^(ab) mod p`
6. Ambos chegam à mesma chave `K` sem nunca transmitir `a` ou `b`

**Segurança:** Baseada no problema do logaritmo discreto (DLP) - computacionalmente inviável calcular `a` a partir de `A = g^a mod p` para `p` suficientemente grande.

### Cifra de César

Cifra de substituição simples que desloca cada letra por `shift` posições no alfabeto.

**Cifragem:** `C = (P + shift) mod 26`  
**Decifragem:** `P = (C - shift) mod 26`

Onde `shift` é derivado de `K` usando SHA-256 como KDF.

---

## Fluxogramas

### Fluxo Geral do Sistema

```
┌─────────────────────────────────────────────────────────────────┐
│                         INÍCIO                                  │
└───────────────────────────┬─────────────────────────────────────┘
                            │
                            ▼
                ┌───────────────────────┐
                │  Escolher --role?     │
                └───────┬───────────────┘
                        │
        ┌───────────────┼───────────────┐
        │               │               │
        ▼               ▼               ▼
   ┌─────────┐    ┌─────────┐    ┌──────────────┐
   │  Alice  │    │   Bob   │    │  Atacante    │
   └────┬────┘    └────┬────┘    └──────┬───────┘
        │              │                │
        │              │                ▼
        │              │         ┌───────────────┐
        │              │         │ Escutar canal │
        │              │         │  multicast    │
        │              │         └───────┬───────┘
        │              │                 │
        │              │                 ▼
        │              │         ┌───────────────┐
        │              │         │ Capturar A, B │
        │              │         │ e ciphertexts │
        │              │         └───────┬───────┘
        │              │                 │
        │              │                 ▼
        │              │         ┌───────────────┐
        │              │         │ Ctrl+C: Exibir│
        │              │         │    análise    │
        │              │         └───────────────┘
        │              │
        ▼              ▼
  [Ver Fluxo Alice]  [Ver Fluxo Bob]
```

### Fluxo de Alice (Iniciadora)

```
┌──────────────────────┐
│ INÍCIO - run_alice() │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ Validar p e g        │
│ (primalidade)        │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ Inicializar socket   │
│ multicast            │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 1:             │
│ Gerar chaves (a, A)  │
│ a ← random[2, p-2]   │
│ A ← g^a mod p        │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 2:             │
│ Enviar PUBKEY (A)    │
│ via multicast        │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 3:             │
│ Aguardar PUBKEY (B)  │
│ de Bob               │
│                      │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 4:             │
│ Calcular K = B^a % p │
│ Derivar shift de K   │
│ shift ← SHA256(K)%26 │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 5:             │
│ Cifrar mensagem      │
│ cipher ← Caesar(msg) │
│ Enviar CIPHERTEXT    │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 6:             │
│ Aguardar resposta    │
│ cifrada de Bob       │
│ Decifrar com shift   │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ Fechar socket        │
│ FIM                  │
└──────────────────────┘
```

### Fluxo de Bob (Receptor)

```
┌────────────────────┐
│ INÍCIO - run_bob() │
└─────────┬──────────┘
          │
          ▼
┌──────────────────────┐
│ Validar p e g        │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ Inicializar socket   │
└──────────┬───────────┘
           │
           ▼ 
┌──────────────────────┐
│ ETAPA 1:             │
│ Aguardar PUBKEY (A)  │
│ de Alice             │
│                      │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 2:             │
│ Gerar chaves (b, B)  │
│ b ← random[2, p-2]   │
│ B ← g^b mod p        │
│ Enviar PUBKEY (B)    │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 3:             │
│ Calcular K = A^b % p │
│ Derivar shift de K   │
│ shift ← SHA256(K)%26 │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ ETAPA 4:             │
│ Aguardar CIPHERTEXT  │
│ de Alice             │
│ Decifrar mensagem    │
└─────────┬────────────┘
          │
          ▼
┌──────────────────────┐
│ ETAPA 5:             │
│ Cifrar resposta      │
│ Enviar CIPHERTEXT    │
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐
│ Fechar socket        │
│ FIM                  │
└──────────────────────┘
```

---

## 🧮 Pseudocódigo das Funções Essenciais

### 1. Geração de Chaves Diffie-Hellman

```pseudocode
FUNÇÃO gerar_chaves_diffie_hellman(p, g):
    ENTRADA:
        p: número primo (módulo)
        g: gerador do grupo
    
    SAÍDA:
        (privada, publica): tupla com chaves
    
    INÍCIO
        // Gerar chave privada aleatória segura
        privada ← RANDOM_SEGURO(2, p-2)
        
        // Calcular chave pública
        publica ← g^privada mod p
        
        RETORNAR (privada, publica)
    FIM
```

### 2. Cálculo de Chave Compartilhada

```pseudocode
FUNÇÃO calcular_chave_compartilhada(pubkey_outra_parte, privkey_propria, p):
    ENTRADA:
        pubkey_outra_parte: chave pública recebida (A ou B)
        privkey_propria: chave privada própria (a ou b)
        p: número primo (módulo)
    
    SAÍDA:
        K: chave compartilhada
    
    INÍCIO
        // Ambas as partes chegam ao mesmo K
        // Alice: K = B^a mod p = (g^b)^a mod p = g^(ab) mod p
        // Bob:   K = A^b mod p = (g^a)^b mod p = g^(ab) mod p
        
        K ← pubkey_outra_parte^privkey_propria mod p
        
        RETORNAR K
    FIM
```

### 3. Derivação de Shift da Cifra de César

```pseudocode
FUNÇÃO derivar_shift(K):
    ENTRADA:
        K: chave compartilhada (número inteiro)
    
    SAÍDA:
        shift: deslocamento [0-25] para Cifra de César
    
    INÍCIO
        // Converter K para string e calcular hash
        K_string ← CONVERTER_PARA_STRING(K)
        hash ← SHA256(K_string)
        
        // Converter hash para inteiro grande
        hash_int ← BYTES_PARA_INT(hash)
        
        // Mapear para intervalo [0, 25]
        shift ← hash_int mod 26
        
        RETORNAR shift
    FIM
```

### 4. Cifra de César

```pseudocode
FUNÇÃO caesar_encrypt(texto, shift):
    ENTRADA:
        texto: string em texto claro
        shift: deslocamento [0-25]
    
    SAÍDA:
        texto_cifrado: string cifrada
    
    INÍCIO
        texto_cifrado ← ""
        
        PARA CADA caractere EM texto FAÇA
            SE caractere É LETRA_MINUSCULA ENTÃO
                posicao ← CODIGO_ASCII(caractere) - CODIGO_ASCII('a')
                nova_posicao ← (posicao + shift) mod 26
                novo_char ← CHAR(nova_posicao + CODIGO_ASCII('a'))
                texto_cifrado ← texto_cifrado + novo_char
            
            SENÃO SE caractere É LETRA_MAIUSCULA ENTÃO
                posicao ← CODIGO_ASCII(caractere) - CODIGO_ASCII('A')
                nova_posicao ← (posicao + shift) mod 26
                novo_char ← CHAR(nova_posicao + CODIGO_ASCII('A'))
                texto_cifrado ← texto_cifrado + novo_char
            
            SENÃO
                // Manter caracteres não-alfabéticos inalterados
                texto_cifrado ← texto_cifrado + caractere
            FIM SE
        FIM PARA
        
        RETORNAR texto_cifrado
    FIM

FUNÇÃO caesar_decrypt(texto_cifrado, shift):
    ENTRADA:
        texto_cifrado: string cifrada
        shift: deslocamento usado na cifragem
    
    SAÍDA:
        texto_claro: string original
    
    INÍCIO
        // Decifragem é cifragem com shift negativo
        RETORNAR caesar_encrypt(texto_cifrado, -shift mod 26)
    FIM
```

### 5. Teste de Primalidade (Miller-Rabin)

```pseudocode
FUNÇÃO primalidade_miller_rabin(n, k):
    ENTRADA:
        n: número a ser testado
        k: número de rounds (precisão)
    
    SAÍDA:
        booleano: TRUE se provavelmente primo, FALSE se composto
    
    INÍCIO
        // Casos triviais
        SE n ≤ 1 ENTÃO RETORNAR FALSE
        SE n ≤ 3 ENTÃO RETORNAR TRUE
        SE n mod 2 = 0 ENTÃO RETORNAR FALSE
        
        // Decompor n-1 = 2^r × d, onde d é ímpar
        r ← 0
        d ← n - 1
        ENQUANTO d mod 2 = 0 FAÇA
            d ← d / 2
            r ← r + 1
        FIM ENQUANTO
        
        // Realizar k rounds de teste
        PARA i DE 1 ATÉ k FAÇA
            // Escolher testemunha aleatória
            a ← RANDOM(2, n-2)
            
            // Calcular x = a^d mod n
            x ← a^d mod n
            
            SE x = 1 OU x = n-1 ENTÃO
                CONTINUAR  // Passar para próximo round
            FIM SE
            
            // Testar squaring
            composto ← TRUE
            PARA j DE 1 ATÉ r-1 FAÇA
                x ← x^2 mod n
                SE x = n-1 ENTÃO
                    composto ← FALSE
                    SAIR DO LOOP
                FIM SE
            FIM PARA
            
            SE composto ENTÃO
                RETORNAR FALSE  // Definitivamente composto
            FIM SE
        FIM PARA
        
        RETORNAR TRUE  // Provavelmente primo
    FIM
```

### 6. Protocolo Multicast

```pseudocode
FUNÇÃO inicializar_socket_multicast(grupo, porta):
    ENTRADA:
        grupo: endereço IP multicast (ex: "239.1.1.1")
        porta: número da porta UDP
    
    SAÍDA:
        socket: socket configurado ou NULL se erro
    
    INÍCIO
        // Criar socket UDP
        socket ← CRIAR_SOCKET(UDP, IPv4)
        
        // Permitir múltiplos processos na mesma porta
        CONFIGURAR_OPCAO(socket, SO_REUSEADDR, TRUE)
        
        // Associar socket à porta
        BIND(socket, "", porta)
        
        // Juntar-se ao grupo multicast
        mreq ← STRUCT_PACK(grupo, INADDR_ANY)
        CONFIGURAR_OPCAO(socket, IP_ADD_MEMBERSHIP, mreq)
        
        // Configurar timeout
        CONFIGURAR_TIMEOUT(socket, 5 segundos)
        
        RETORNAR socket
    FIM

FUNÇÃO enviar_mensagem_multicast(socket, mensagem, grupo, porta):
    ENTRADA:
        socket: socket configurado
        mensagem: dicionário Python
        grupo: endereço destino
        porta: porta destino
    
    INÍCIO
        // Serializar para JSON
        json_string ← JSON_SERIALIZAR(mensagem)
        bytes ← CODIFICAR_UTF8(json_string)
        
        // Enviar via UDP
        SENDTO(socket, bytes, (grupo, porta))
    FIM

FUNÇÃO receber_mensagem_multicast(socket):
    ENTRADA:
        socket: socket configurado
    
    SAÍDA:
        mensagem: dicionário deserializado ou NULL
    
    INÍCIO
        TENTAR
            // Receber bytes do socket
            bytes, endereco ← RECVFROM(socket, 4096)
            
            // Decodificar e desserializar
            json_string ← DECODIFICAR_UTF8(bytes)
            mensagem ← JSON_DESSERIALIZAR(json_string)
            
            RETORNAR mensagem
        
        CAPTURAR TIMEOUT:
            RETORNAR NULL
        
        CAPTURAR JSON_ERROR:
            RETORNAR NULL
        FIM TENTAR
    FIM
```

### 7. Protocolo Principal (Alice)

```pseudocode
FUNÇÃO executar_alice(p, g, mensagem):
    ENTRADA:
        p: número primo
        g: gerador
        mensagem: texto a enviar para Bob
    
    INÍCIO
        // Validação inicial
        SE NÃO validar_parametros(p, g) ENTÃO
            ERRO("Parâmetros inválidos")
        FIM SE
        
        // Inicializar rede
        socket ← inicializar_socket_multicast()
        
        // ETAPA 1: Gerar chaves
        (a, A) ← gerar_chaves_diffie_hellman(p, g)
        IMPRIMIR("Chave privada a gerada (secreta)")
        IMPRIMIR("Chave pública A = " + A)
        
        // ETAPA 2: Enviar chave pública
        msg_pubkey ← {"type": "PUBKEY", "sender": "Alice", "value": A}
        enviar_mensagem_multicast(socket, msg_pubkey)
        IMPRIMIR("Chave pública enviada")
        
        // ETAPA 3: Aguardar chave pública de Bob
        B ← NULL
        IMPRIMIR("Aguardando chave pública de Bob...")
        ENQUANTO B = NULL FAÇA
            msg ← receber_mensagem_multicast(socket)
            
            SE msg ≠ NULL E msg["type"] = "PUBKEY" E msg["sender"] ≠ "Alice" ENTÃO
                B ← msg["value"]
                IMPRIMIR("Chave pública B recebida: " + B)
            FIM SE
        FIM ENQUANTO
        
        // ETAPA 4: Calcular chave compartilhada
        K ← calcular_chave_compartilhada(B, a, p)
        shift ← derivar_shift(K)
        IMPRIMIR("Chave compartilhada K calculada")
        IMPRIMIR("Shift derivado: " + shift)
        
        // ETAPA 5: Cifrar e enviar mensagem
        texto_cifrado ← caesar_encrypt(mensagem, shift)
        IMPRIMIR("Mensagem original: " + mensagem)
        IMPRIMIR("Mensagem cifrada: " + texto_cifrado)
        
        msg_cipher ← {"type": "CIPHERTEXT", "sender": "Alice", "payload": texto_cifrado}
        enviar_mensagem_multicast(socket, msg_cipher)
        IMPRIMIR("Mensagem cifrada enviada")
        
        // ETAPA 6: Aguardar resposta
        IMPRIMIR("Aguardando resposta de Bob...")
        ENQUANTO TRUE FAÇA
            msg ← receber_mensagem_multicast(socket)
            
            SE msg ≠ NULL E msg["type"] = "CIPHERTEXT" E msg["sender"] = "Bob" ENTÃO
                resposta_cifrada ← msg["payload"]
                resposta ← caesar_decrypt(resposta_cifrada, shift)
                IMPRIMIR("Resposta cifrada: " + resposta_cifrada)
                IMPRIMIR("Resposta decifrada: " + resposta)
                SAIR DO LOOP
            FIM SE
        FIM ENQUANTO
        
        // Finalizar
        FECHAR(socket)
        IMPRIMIR("Protocolo concluído com sucesso")
    FIM
```

---

## 🚀 Exemplos de Uso

### Exemplo 1: Comunicação Básica Alice ↔ Bob

**Terminal 1 - Bob (deve iniciar primeiro):**
```bash
python main.py --role bob --p 23 --g 5 --reply "Olá, Alice!"
```

**Terminal 2 - Alice:**
```bash
python main.py --role alice --p 23 --g 5 --message "Olá, Bob!"
```

**Saída esperada (Bob):**
```
======================================================================
  BOB - Iniciando protocolo Diffie-Hellman
======================================================================
  [*] Parâmetros públicos:
     p (primo) = 23
     g (gerador) = 5

======================================================================
  BOB - Etapa 1: Aguardando Chave Pública de Alice
======================================================================
  [...] Aguardando chave pública de Alice...
  [+] Chave pública A recebida de Alice: A = 8

======================================================================
  BOB - Etapa 2: Geração e Envio de Chave Pública
======================================================================
  [+] Chave privada 'b' gerada (mantida em segredo)
  [+] Chave pública B = 19
  [->] Enviando chave pública para o grupo multicast: B = 19

======================================================================
  BOB - Etapa 3: Cálculo da Chave Compartilhada
======================================================================
  [+] Chave compartilhada K calculada
  [+] Shift para Cifra de César derivado: 7

======================================================================
  BOB - Etapa 4: Recepção de Mensagem Cifrada
======================================================================
  [...] Aguardando mensagem cifrada de Alice...
  [UNLOCK] Mensagem recebida e decifrada:
           Texto cifrado: 'Vsá, Ivi!'
           Texto decifrado: 'Olá, Bob!'

======================================================================
  BOB - Etapa 5: Envio de Resposta Cifrada
======================================================================
  [LOCK] Cifrando resposta com shift = 7
         Texto original: 'Olá, Alice!'
         Texto cifrado: 'Vsá, Hspjl!'
  [->] Resposta cifrada enviada

======================================================================
  BOB - Protocolo Finalizado com Sucesso
======================================================================
```

### Exemplo 2: Monitoramento do Atacante

**Terminal 1 - Atacante (iniciar primeiro):**
```bash
python main.py --role atacante
```

**Terminal 2 - Bob:**
```bash
python main.py --role bob --p 23 --g 5
```

**Terminal 3 - Alice:**
```bash
python main.py --role alice --p 23 --g 5 --message "Segredo importante"
```

**Após comunicação terminar, pressionar Ctrl+C no terminal do Atacante:**

```
======================================================================
  ATACANTE - Iniciando Monitoramento Passivo
======================================================================
  [*] Modo: Escuta passiva (eavesdropping)
  [*] Objetivo: Capturar todas as mensagens da rede

======================================================================
  ATACANTE - Escutando o Canal Multicast
======================================================================
  [...] Aguardando mensagens (pressione Ctrl-C para parar)...

  [INTERCEPTED #1] Tipo: PUBKEY, Remetente: Alice
                      Chave pública capturada: 8

  [INTERCEPTED #2] Tipo: PUBKEY, Remetente: Bob
                      Chave pública capturada: 19

  [INTERCEPTED #3] Tipo: CIPHERTEXT, Remetente: Alice
                      Texto cifrado: 'Zlnylkv ptwvyahual'

  [INTERCEPTED #4] Tipo: CIPHERTEXT, Remetente: Bob
                      Texto cifrado: 'Vsá, Hspjl!'

^C
======================================================================
  ATACANTE - Análise dos Dados Capturados
======================================================================
  [*] Total de mensagens interceptadas: 4

  [*] Dados públicos capturados:
      - Chave pública de Alice (A): 8
      - Chave pública de Bob (B): 19

  [*] Textos cifrados capturados:
      1. De Alice: 'Zlnylkv ptwvyahual'
      2. De Bob: 'Vsá, Hspjl!'

  [!] LIMITAÇÃO DO ATACANTE:
      - Sem conhecimento de 'a' (privada de Alice) ou 'b' (privada de Bob)
      - Impossível calcular K = g^(ab) mod p
      - Impossível derivar o shift da Cifra de César
      - Textos cifrados permanecem ilegíveis

======================================================================
  ATACANTE - Monitoramento Finalizado
======================================================================
```

### Exemplo 3: Usando Parâmetros Diferentes

```bash
# Bob com p=47, g=5
python main.py --role bob --p 47 --g 5 --reply "Resposta segura"

# Alice com os mesmos parâmetros
python main.py --role alice --p 47 --g 5 --message "Dados confidenciais"
```

### Exemplo 4: Teste Automatizado (Windows)

**Usando o script batch fornecido:**
```bash
.\run_demo.bat
```

Este script abre 3 terminais CMD automaticamente:
1. Atacante (monitorando)
2. Bob (aguardando)
3. Alice (iniciando comunicação)

---

## 📁 Estrutura de Arquivos

```
Diffie Hellman Key Exchange/
│
├── main.py                 # Script principal com 3 papéis (Alice/Bob/Atacante)
├── utils.py                # Funções auxiliares (crypto, rede, validação)
├── run_demo.bat            # Script Windows para teste automatizado
├── README.md               # Este documento (relatório técnico)
```

---

## 🔬 Análise de Segurança

### Pontos Fortes

1. **Diffie-Hellman:**
   - Chave compartilhada nunca é transmitida
   - Baseado em problema matematicamente difícil (DLP)
   - Chaves privadas geradas com `secrets` (criptograficamente seguro)

2. **Teste de Primalidade:**
   - Miller-Rabin com k=10 rounds
   - Probabilidade de erro < 2^(-20) ≈ 0.0001%

3. **Derivação de Shift:**
   - SHA-256 como KDF previne predição do shift
   - Mesmo com K muito próximos, shifts diferem completamente

### Limitações (Ambiente Educacional)

1. **Parâmetros Pequenos:**
   - p=23 é trivialmente pequeno (força bruta viável)
   - Produção: usar p com 2048+ bits

2. **Cifra de César:**
   - Extremamente fraca (26 possibilidades)
   - Vulnerável a análise de frequência
   - Produção: usar AES, ChaCha20, etc.

3. **Sem Autenticação:**
   - Vulnerável a Man-in-the-Middle (MITM)
   - Produção: adicionar assinaturas digitais, certificados

### Vulnerabilidades Demonstradas

**O que o Atacante PODE fazer:**
- ✅ Capturar todas as mensagens públicas (A, B)
- ✅ Capturar todos os ciphertexts
- ✅ Conhecer p e g (parâmetros públicos)
- ✅ Saber que Cifra de César está sendo usada

**O que o Atacante NÃO PODE fazer:**
- ❌ Descobrir chaves privadas `a` ou `b`
- ❌ Calcular K = g^(ab) mod p (problema do logaritmo discreto)
- ❌ Derivar o shift sem conhecer K
- ❌ Decifrar mensagens sem o shift correto

---

## 🧪 Testes e Validação

### Casos de Teste

#### Teste 1: Validação de Parâmetros
```python
# p não-primo deve falhar
python main.py --role alice --p 24 --g 5
# Saída esperada: "p deve ser primo"

# g fora do intervalo deve falhar
python main.py --role alice --p 23 --g 25
# Saída esperada: "g deve satisfazer 1 < g < p"
```

#### Teste 2: Consistência de K
```python
# Alice e Bob devem calcular mesmo K com mesmo p, g
# Verificar que shift derivado é idêntico
# (Ambos devem conseguir decifrar mensagens um do outro)
```

---

## 🎓 Conceitos Aprendidos

### Criptografia
- Troca de chaves Diffie-Hellman
- Problema do logaritmo discreto
- Key Derivation Functions (KDF)
- Cifras de substituição (Caesar)

### Redes
- Multicast UDP (IP classe D)
- Sockets em Python
- Comunicação em grupo
- Serialização JSON

### Matemática
- Aritmética modular
- Exponenciação modular eficiente
- Testes de primalidade probabilísticos
- Funções hash criptográficas

### Segurança
- Ataques passivos vs ativos
- Espionagem de canal (eavesdropping)
- Limitações de atacantes passivos
- Importância de autenticação (prevenir MITM)

---
