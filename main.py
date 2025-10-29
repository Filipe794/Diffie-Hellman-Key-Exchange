import argparse
import json
import logging
import socket
import struct
import sys
import time
from utils import *

# Redes: os helpers de socket/multicast foram movidos para `utils.py`.
# Use `inicializar_socket`, `enviar_json`, `receber_json`, `safe_close`,
# e as constantes `MULTICAST_GROUP`, `MULTICAST_PORT`, `TIMEOUT` etc.

logging.basicConfig(
    level=logging.INFO, 
    format='%(message)s'  # Formato simplificado para melhor legibilidade
)

def print_header(agent: str, title: str):
    """
    Imprime um cabeçalho visual formatado para separar etapas do protocolo.
    
    Args:
        agent: Nome do agente (Alice, Bob ou Atacante)
        title: Título da etapa atual
    """
    print("\n" + "="*70)
    print(f"  {agent.upper()} - {title}")
    print("="*70)

# -------------------- Funções de alto nível de Alice --------------------
def gerar_chaves_e_publicar(p: int, g: int):
    """
    Gera par de chaves Diffie-Hellman para Alice.
    Calcula chave privada 'a' aleatória e chave pública A = g^a mod p.
    
    Args:
        p: Número primo (módulo)
        g: Gerador do grupo
    
    Returns:
        Tupla (a, A) onde a é a chave privada e A é a chave pública
    """
    a = gerar_privada(p)
    A = pow(g, a, p)
    print(f"  [+] Chave privada 'a' gerada (mantida em segredo)")
    print(f"  [+] Chave pública A = {A}")
    return a, A

def enviar_pubkey(sock, A: int, sender: str = "Alice"):
    """
    Envia chave pública via multicast em formato JSON.
    
    Args:
        sock: Socket UDP configurado para multicast
        A: Valor da chave pública a ser enviada
        sender: Nome do remetente (padrão: "Alice")
    """
    obj = {"type": "PUBKEY", "sender": sender, "value": A}
    enviar_json(sock, obj)
    print(f"  [->] Enviando chave pública para o grupo multicast: A = {A}")

def aguardar_pubkey_do_bob(sock, retries=RETRY_COUNT, ignore_sender: str = "Alice"):
    """
    Aguarda recebimento da chave pública de Bob via multicast.
    Filtra mensagens do próprio remetente (loopback) e tenta múltiplas vezes em caso de timeout.
    
    Args:
        sock: Socket UDP configurado para multicast
        retries: Número de tentativas antes de falhar
        ignore_sender: Nome do remetente a ignorar (evita loopback)
    
    Returns:
        B: Chave pública de Bob
    
    Raises:
        RuntimeError: Se não receber PUBKEY após todas as tentativas
    """
    print(f"  [...] Aguardando chave pública do Bob...")
    
    attempt = 0
    while attempt < retries:
        attempt += 1
        obj = receber_json(sock)

        if obj is None:
            continue

        if obj.get("type") == "PUBKEY":
            if obj.get("sender") == ignore_sender:
                continue
            
            for key in ("value", "B", "pubkey", "A"):
                if key in obj:
                    try:
                        B = int(obj[key])
                        print(f"  [+] Chave pública B recebida do Bob: B = {B}")
                        return B
                    except (ValueError, TypeError):
                        break

    raise RuntimeError(f"Falha ao receber PUBKEY do Bob após {retries} tentativas")

def calcular_chave_compartilhada(B: int, a: int, p: int) -> int:
    """
    Calcula a chave compartilhada usando Diffie-Hellman: K = B^a mod p.
    Tanto Alice quanto Bob chegam ao mesmo K usando suas chaves privadas.
    
    Args:
        B: Chave pública recebida da outra parte
        a: Chave privada própria
        p: Número primo (módulo)
    
    Returns:
        K: Chave compartilhada secreta
    """
    K = pow(B, a, p)
    print(f"  [+] Chave compartilhada K calculada")
    return K

def cifrar_e_enviar_texto(sock, texto: str, shift: int, sender: str = "Alice", filename: str = None):
    """
    Cifra mensagem usando Cifra de César e envia via multicast.
    O shift é derivado da chave compartilhada K, garantindo que apenas quem
    conhece K pode cifrar/decifrar corretamente.
    
    Args:
        sock: Socket UDP configurado para multicast
        texto: Mensagem em texto claro
        shift: Deslocamento para Cifra de César (derivado de K)
        sender: Nome do remetente
        filename: Nome de arquivo opcional (para transferência de arquivos)
    """
    texto_cifrado = caesar_encrypt(texto, shift)
    print(f"  [LOCK] Cifrando mensagem com shift = {shift}")
    print(f"         Texto original: '{texto}'")
    print(f"         Texto cifrado: '{texto_cifrado}'")
    obj = {"type": "CIPHERTEXT", "sender": sender, "payload": texto_cifrado}
    if filename:
        obj["filename"] = filename
    enviar_json(sock, obj)
    print(f"  [->] Mensagem cifrada enviada")

def aguardar_resposta(sock, shift: int, sender_name: str = "Bob"):
    """
    Aguarda mensagem cifrada (CIPHERTEXT) via multicast e a decifra.
    Usa o mesmo shift derivado de K para recuperar o texto original.
    
    Args:
        sock: Socket UDP configurado para multicast
        shift: Deslocamento para Cifra de César (derivado de K)
        sender_name: Nome esperado do remetente
    
    Returns:
        Texto decifrado ou None se falhar
    """
    print(f"  [...] Aguardando resposta de {sender_name}...")

    obj = receber_json(sock)

    if obj is None:
        print(f"  [!] Nenhuma mensagem recebida")
        return None

    if obj.get("type") != "CIPHERTEXT":
        return None

    ciphertext = obj.get("payload")
    if ciphertext is None:
        return None

    try:
        plaintext = caesar_decrypt(ciphertext, shift)
        print(f"  [UNLOCK] Mensagem recebida e decifrada:")
        print(f"           Texto cifrado: '{ciphertext}'")
        print(f"           Texto decifrado: '{plaintext}'")
        return plaintext
    except Exception as e:
        print(f"  [X] Falha ao decifrar mensagem: {e}")
        return None

# -------------------- Main flow --------------------

# Parâmetros Diffie-Hellman de exemplo (apenas para teste didático)
DEFAULT_P = 23
DEFAULT_G = 5

def run_alice(p: int, g: int, message_to_send: str, timeout: int = TIMEOUT):
    """
    Executa o papel de Alice no protocolo Diffie-Hellman com Cifra de César.
    
    Fluxo:
        1. Gera chaves (a, A) e envia A via multicast
        2. Aguarda chave pública B de Bob
        3. Calcula chave compartilhada K = B^a mod p
        4. Deriva shift da Cifra de César a partir de K
        5. Cifra e envia mensagem
        6. Aguarda resposta cifrada de Bob
    
    Args:
        p: Número primo (parâmetro público Diffie-Hellman)
        g: Gerador (parâmetro público Diffie-Hellman)
        message_to_send: Mensagem a ser enviada para Bob
        timeout: Timeout para operações de rede
    
    Returns:
        0 se bem-sucedido, 1 em caso de erro
    """
    print_header("Alice", "Iniciando protocolo Diffie-Hellman")
    print(f"  [*] Parâmetros públicos:")
    print(f"     p (primo) = {p}")
    print(f"     g (gerador) = {g}")
    
    if not validar_parametros(p, g):
        print("  [X] Parâmetros inválidos. Abortando.")
        return 1

    sock = inicializar_socket()
    if not sock:
        print("  [X] Falha ao inicializar socket")
        return 1

    # Etapa 1: Gerar e publicar A
    print_header("Alice", "Etapa 1: Geração de Chaves")
    a, A = gerar_chaves_e_publicar(p, g)
    
    print_header("Alice", "Etapa 2: Envio da Chave Pública")
    enviar_pubkey(sock, A, sender="Alice")

    # Etapa 3: Esperar B do Bob
    print_header("Alice", "Etapa 3: Recepção da Chave Pública de Bob")
    try:
        B = aguardar_pubkey_do_bob(sock)
    except RuntimeError as e:
        print(f"  [X] {e}")
        return 1

    # Etapa 4: Calcular K e derivar shift
    print_header("Alice", "Etapa 4: Cálculo da Chave Compartilhada")
    K = calcular_chave_compartilhada(B, a, p)
    shift = derive_shift_from_shared(K)
    print(f"  [+] Shift para Cifra de César derivado: {shift}")

    # Etapa 5: Cifrar e enviar mensagem
    print_header("Alice", "Etapa 5: Envio de Mensagem Cifrada")
    cifrar_e_enviar_texto(sock, message_to_send, shift, sender="Alice")

    # Etapa 6: Aguardar resposta do Bob
    print_header("Alice", "Etapa 6: Recepção de Resposta")
    aguardar_resposta(sock, shift, sender_name="Bob")

    safe_close(sock)
    print_header("Alice", "Protocolo Finalizado com Sucesso")
    return 0


def run_bob(p: int, g: int, reply_message: str = "Olá, Alice!", timeout: int = TIMEOUT):
    """
    Executa o papel de Bob no protocolo Diffie-Hellman com Cifra de César.
    
    Fluxo:
        1. Aguarda chave pública A de Alice
        2. Gera chaves (b, B) e envia B via multicast
        3. Calcula chave compartilhada K = A^b mod p
        4. Deriva shift da Cifra de César a partir de K
        5. Aguarda e decifra mensagem de Alice
        6. Cifra e envia resposta
    
    Args:
        p: Número primo (parâmetro público Diffie-Hellman)
        g: Gerador (parâmetro público Diffie-Hellman)
        reply_message: Mensagem de resposta para Alice
        timeout: Timeout para operações de rede
    
    Returns:
        0 se bem-sucedido, 1 em caso de erro
    """
    print_header("Bob", "Iniciando protocolo Diffie-Hellman")
    print(f"  [*] Parâmetros públicos:")
    print(f"     p (primo) = {p}")
    print(f"     g (gerador) = {g}")

    if not validar_parametros(p, g):
        print("  [X] Parâmetros inválidos. Abortando.")
        return 1

    sock = inicializar_socket()
    if not sock:
        print("  [X] Falha ao inicializar socket")
        return 1

    # Etapa 1: Esperar PUBKEY de Alice
    print_header("Bob", "Etapa 1: Aguardando Chave Pública de Alice")
    print("  [...] Aguardando chave pública de Alice...")
    
    while True:
        obj = receber_json(sock)
        if obj is None:
            continue
        if obj.get("type") == "PUBKEY":
            if obj.get("sender") == "Bob":
                continue
            
            A = None
            for key in ("value", "A", "pubkey"):
                if key in obj:
                    try:
                        A = int(obj[key])
                    except (ValueError, TypeError):
                        A = None
                    break
            if A is None:
                continue
            print(f"  [+] Chave pública A recebida de Alice: A = {A}")
            break

    # Etapa 2: Gerar e enviar B
    print_header("Bob", "Etapa 2: Geração e Envio de Chave Pública")
    b = gerar_privada(p)
    B = pow(g, b, p)
    print(f"  [+] Chave privada 'b' gerada (mantida em segredo)")
    print(f"  [+] Chave pública B = {B}")
    
    obj = {"type": "PUBKEY", "sender": "Bob", "value": B}
    enviar_json(sock, obj)
    print(f"  [->] Enviando chave pública para o grupo multicast: B = {B}")

    # Etapa 3: Calcular K e derivar shift
    print_header("Bob", "Etapa 3: Cálculo da Chave Compartilhada")
    K = calcular_chave_compartilhada(A, b, p)
    shift = derive_shift_from_shared(K)
    print(f"  [+] Shift para Cifra de César derivado: {shift}")

    # Etapa 4: Aguardar CIPHERTEXT
    print_header("Bob", "Etapa 4: Recepção de Mensagem Cifrada")
    print("  [...] Aguardando mensagem cifrada de Alice...")
    
    while True:
        obj = receber_json(sock)
        if obj is None:
            continue
        if obj.get("type") == "CIPHERTEXT":
            payload = obj.get("payload")
            if payload is None:
                continue
            try:
                plaintext = caesar_decrypt(payload, shift)
                print(f"  [UNLOCK] Mensagem recebida e decifrada:")
                print(f"           Texto cifrado: '{payload}'")
                print(f"           Texto decifrado: '{plaintext}'")
            except Exception as e:
                print(f"  [X] Falha ao decifrar: {e}")
            break

    # Etapa 5: Enviar resposta cifrada
    print_header("Bob", "Etapa 5: Envio de Resposta Cifrada")
    resposta_cifrada = caesar_encrypt(reply_message, shift)
    print(f"  [LOCK] Cifrando resposta com shift = {shift}")
    print(f"         Texto original: '{reply_message}'")
    print(f"         Texto cifrado: '{resposta_cifrada}'")
    enviar_json(sock, {"type": "CIPHERTEXT", "sender": "Bob", "payload": resposta_cifrada})
    print(f"  [->] Resposta cifrada enviada")

    safe_close(sock)
    print_header("Bob", "Protocolo Finalizado com Sucesso")
    return 0


def run_atacante(spoof_pubkey: int = None, inject_text: str = None, listen_only: bool = True):
    """
    Simula um atacante monitorando o canal de comunicação multicast.
    
    Demonstra que um atacante passivo pode capturar:
        - Chaves públicas A e B (tráfego não cifrado)
        - Mensagens cifradas (ciphertext)
    
    Mas NÃO pode:
        - Descobrir as chaves privadas 'a' ou 'b'
        - Calcular a chave compartilhada K = g^(ab) mod p
        - Derivar o shift correto da Cifra de César
        - Decifrar as mensagens
    
    Args:
        spoof_pubkey: Chave pública falsa para enviar (ataque ativo - não usado no modo passivo)
        inject_text: Texto a injetar no canal (ataque ativo - não usado no modo passivo)
        listen_only: Se True, apenas monitora (padrão)
    
    Returns:
        0 ao finalizar (usuário pressiona Ctrl+C para ver análise)
    """
    print_header("Atacante", "Iniciando Monitoramento Passivo")
    print("  [*] Modo: Escuta passiva (eavesdropping)")
    print("  [*] Objetivo: Capturar todas as mensagens da rede")
    print()

    sock = inicializar_socket()
    if not sock:
        print("  [X] Falha ao inicializar socket")
        return 1

    print_header("Atacante", "Escutando o Canal Multicast")
    
    captured_data = {
        'p': None,
        'g': None,
        'A': None,
        'B': None,
        'ciphertexts': []
    }

    try:
        # Se foi pedido spoof, envia uma PUBKEY falsa
        if spoof_pubkey is not None:
            time.sleep(1)
            print(f"  [->] Enviando PUBKEY falsificada: {spoof_pubkey}")
            enviar_json(sock, {"type": "PUBKEY", "sender": "Atacante", "value": int(spoof_pubkey)})

        # Se foi pedido injetar texto, envia um CIPHERTEXT simples (sem cifrar)
        if inject_text is not None:
            time.sleep(1)
            print(f"  [->] Injetando texto: {inject_text}")
            enviar_json(sock, {"type": "CIPHERTEXT", "sender": "Atacante", "payload": str(inject_text)})

        # Loop de escuta: captura e analisa mensagens
        print("  [...] Aguardando mensagens (pressione Ctrl-C para parar)...")
        print()
        
        msg_count = 0
        while True:
            obj = receber_json(sock, timeout=10)
            if obj is None:
                continue
            
            msg_count += 1
            msg_type = obj.get("type", "UNKNOWN")
            sender = obj.get("sender", "UNKNOWN")
            
            print(f"  [INTERCEPTED #{msg_count}] Tipo: {msg_type}, Remetente: {sender}")
            
            if msg_type == "PUBKEY":
                pubkey_value = obj.get("value") or obj.get("pubkey") or obj.get("A") or obj.get("B")
                if pubkey_value:
                    print(f"                      Chave pública capturada: {pubkey_value}")
                    if sender == "Alice":
                        captured_data['A'] = pubkey_value
                    elif sender == "Bob":
                        captured_data['B'] = pubkey_value
            
            elif msg_type == "CIPHERTEXT":
                payload = obj.get("payload", "")
                print(f"                      Texto cifrado: '{payload}'")
                captured_data['ciphertexts'].append({
                    'sender': sender,
                    'payload': payload
                })
            
            print()

    except KeyboardInterrupt:
        print()
        print_header("Atacante", "Análise dos Dados Capturados")
        print(f"  [*] Total de mensagens interceptadas: {msg_count}")
        print()
        print("  [*] Dados públicos capturados:")
        if captured_data['A']:
            print(f"      - Chave pública de Alice (A): {captured_data['A']}")
        if captured_data['B']:
            print(f"      - Chave pública de Bob (B): {captured_data['B']}")
        print()
        print("  [*] Textos cifrados capturados:")
        for idx, ct in enumerate(captured_data['ciphertexts'], 1):
            print(f"      {idx}. De {ct['sender']}: '{ct['payload']}'")
        print()
        print("  [!] LIMITAÇÃO DO ATACANTE:")
        print("      - Sem conhecimento de 'a' (privada de Alice) ou 'b' (privada de Bob)")
        print("      - Impossível calcular K = g^(ab) mod p")
        print("      - Impossível derivar o shift da Cifra de César")
        print("      - Textos cifrados permanecem ilegíveis")
        print()
        
    finally:
        safe_close(sock)

    print_header("Atacante", "Monitoramento Finalizado")
    return 0


def parse_args_and_run():
    """
    Processa argumentos da linha de comando e executa o papel selecionado.
    
    Permite executar Alice, Bob ou Atacante a partir do mesmo script,
    facilitando testes e demonstrações do protocolo.
    
    Returns:
        Código de saída do papel executado (0 = sucesso, 1 = erro)
    """
    parser = argparse.ArgumentParser(description="Entrypoint único para Alice/Bob/Atacante (multicast)")
    parser.add_argument("--role", choices=["alice", "bob", "atacante"], required=True, help="Papel a executar")
    parser.add_argument("--p", type=int, default=DEFAULT_P, help="Prime number p (Diffie-Hellman)")
    parser.add_argument("--g", type=int, default=DEFAULT_G, help="Generator g (Diffie-Hellman)")
    parser.add_argument("--message", type=str, default="Olá, Bob!", help="Mensagem de Alice para Bob")
    parser.add_argument("--reply", type=str, default="Olá, Alice!", help="Mensagem de resposta do Bob")
    parser.add_argument("--spoof-pubkey", type=int, help="Atacante: enviar PUBKEY falsificada")
    parser.add_argument("--inject-text", type=str, help="Atacante: injetar texto no canal")

    args = parser.parse_args()

    if args.role == "alice":
        return run_alice(args.p, args.g, args.message)
    elif args.role == "bob":
        return run_bob(args.p, args.g, args.reply)
    else:
        return run_atacante(spoof_pubkey=args.spoof_pubkey, inject_text=args.inject_text)


if __name__ == "__main__":
    sys.exit(parse_args_and_run())
