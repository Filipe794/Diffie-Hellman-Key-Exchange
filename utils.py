import logging
import secrets
import hashlib
import socket
import struct
import json
import time
from typing import Optional, Dict

def primalidade_miller_rabin(n: int, k: int = 10) -> bool:
    """
    Teste probabilístico de primalidade de Miller–Rabin.
    
    Verifica se um número é primo com alta probabilidade. A chance de erro
    diminui exponencialmente com k (número de rounds). Com k=10, a probabilidade
    de identificar erroneamente um número composto como primo é < 2^(-20).
    
    Args:
        n: Número a ser testado
        k: Número de rounds (maior = mais confiável, padrão=10)
    
    Returns:
        True se n é provavelmente primo, False se é composto
    """
    
    # --- Casos triviais ---
    if n <= 1:
        return False
    if n <= 3:
        return True
    if n % 2 == 0:
        return False
    
    # --- Decompor n-1 em 2^r * d, com d ímpar ---
    r = 0
    d = n - 1
    while d % 2 == 0:
        d //= 2
        r += 1
    
    # --- Teste probabilístico ---
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2  # 2 ≤ a ≤ n−2, o +2 serve para ajustar o intervalo de randbelow
        x = pow(a, d, n) # a^d % n
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            # Nenhum x chegou a n-1 → composto
            return False
    
    # Passou todos os testes → provavelmente primo
    return True

def validar_parametros(p: int, g: int) -> bool:
    """
    Valida parâmetros públicos do Diffie-Hellman (p e g).
    
    Requisitos de segurança:
        - p deve ser primo (verificado por Miller-Rabin)
        - p deve ser > 2
        - g deve estar no intervalo (1, p), ou seja: 1 < g < p
        - g deve ser um gerador do grupo multiplicativo Z*_p (não verificado aqui)
    
    Args:
        p: Número primo (módulo)
        g: Gerador do grupo
    
    Returns:
        True se os parâmetros são válidos, False caso contrário
    """
    if not (isinstance(p, int) and isinstance(g, int)):
        logging.error("p e g devem ser inteiros")
        return False
    if p <= 2:
        logging.error("p deve ser > 2")
        return False
    if not (1 < g < p):
        logging.error("g deve satisfazer 1 < g < p")
        return False
    if not primalidade_miller_rabin(p):
        logging.error("p deve ser primo")
        return False
    return True

def gerar_privada(p: int) -> int:
    """
    Gera chave privada criptograficamente segura para Diffie-Hellman.
    
    Usa secrets.randbelow() para garantir aleatoriedade adequada para criptografia
    (superior a random.randint()). O intervalo [2, p-2] evita valores triviais
    (0, 1, p-1) que comprometeriam a segurança.
    
    Args:
        p: Número primo (módulo do Diffie-Hellman)
    
    Returns:
        Chave privada aleatória no intervalo [2, p-2]
    """
    privado = secrets.randbelow(p - 3) + 2
    return privado

def derive_shift_from_shared(K: int) -> int: 
    """
    Deriva um shift [0-25] a partir da chave compartilhada K usando SHA-256 como KDF.
    
    Esta função funciona como uma Key Derivation Function (KDF) simples:
    converte a chave compartilhada K (que pode ser um número grande) em um
    shift utilizável pela Cifra de César. O uso de SHA-256 garante que:
        - Pequenas mudanças em K resultam em shifts completamente diferentes
        - O mapeamento K -> shift não é facilmente reversível
        - A distribuição dos shifts é aproximadamente uniforme
    
    Args:
        K: Chave compartilhada calculada via Diffie-Hellman
    
    Returns:
        Shift no intervalo [0, 25] para uso na Cifra de César
    """
    h = hashlib.sha256(str(K).encode()).digest()
    shift = int.from_bytes(h, 'big') % 26
    return shift

def caesar_encrypt(text: str, shift: int) -> str:
    """
    Cifra texto usando Cifra de César com deslocamento especificado.
    
    A Cifra de César desloca cada letra do alfabeto por 'shift' posições:
        - Letras maiúsculas (A-Z) são deslocadas mantendo o case
        - Letras minúsculas (a-z) são deslocadas mantendo o case
        - Caracteres não-alfabéticos (espaços, pontuação, números) são mantidos
        - O deslocamento é circular: após Z vem A (módulo 26)
    
    Args:
        text: Texto em claro a ser cifrado
        shift: Número de posições para deslocar (tipicamente 0-25)
    
    Returns:
        Texto cifrado
    """
    resultado = ""

    for caractere in text:
        # Verifica se é letra minúscula
        if 'a' <= caractere <= 'z':
            # Converte a letra em número 0–25
            posicao = ord(caractere) - ord('a')
            # Aplica o deslocamento
            nova_posicao = (posicao + shift) % 26
            # Converte de volta para letra
            nova_letra = chr(nova_posicao + ord('a'))
            resultado += nova_letra

        # Verifica se é letra maiúscula
        elif 'A' <= caractere <= 'Z':
            posicao = ord(caractere) - ord('A')
            nova_posicao = (posicao + shift) % 26
            nova_letra = chr(nova_posicao + ord('A'))
            resultado += nova_letra

        # Se não for letra, apenas copia
        else:
            resultado += caractere

    return resultado

def caesar_decrypt(text: str, shift: int) -> str:    
    """
    Decifra texto cifrado com Cifra de César aplicando deslocamento inverso.
    
    A decifragem é simplesmente a cifragem com shift negativo: se a mensagem
    foi cifrada com +7, deciframos com -7 (equivalente a +19 em módulo 26).
    Reutiliza caesar_encrypt() para evitar duplicação de código.
    
    Args:
        text: Texto cifrado
        shift: Mesmo shift usado na cifragem
    
    Returns:
        Texto decifrado (original)
    """
    return caesar_encrypt(text, (-shift) % 26)

# -------------------- Helpers de rede / multicast --------------------
# POR QUE MULTICAST?
# - Permite comunicação 1-para-N sem conhecer IPs dos participantes
# - Ideal para demonstrar protocolo onde múltiplos agentes (Alice, Bob, Atacante)
#   escutam o mesmo canal simultaneamente
# - Simula ambiente de rede broadcast onde atacantes podem espionar tráfego
# - Facilita testes locais (todos os processos recebem as mesmas mensagens)

# ESCOLHA DO ENDEREÇO MULTICAST:
# - Faixa 239.0.0.0/8 é reservada para multicast "administratively scoped"
# - 239.1.1.1 é arbitrário dentro da faixa, evita conflito com outros serviços
# - Esta faixa não roteia além da rede local (ideal para testes educacionais)

# ESCOLHA DA PORTA:
# - Porta 5007 é não-privilegiada (>1024) e geralmente livre
# - Não conflita com serviços comuns (HTTP=80, SSH=22, etc.)
# - Qualquer porta >1024 funcionaria; 5007 foi escolhida arbitrariamente

MULTICAST_GROUP = "239.1.1.1"  # Endereço multicast na faixa administratively scoped
MULTICAST_PORT = 5007           # Porta não-privilegiada arbitrária
BUFFER_SIZE = 4096              # Tamanho do buffer UDP (suficiente para mensagens JSON)
TIMEOUT = 5                     # Timeout em segundos para operações de rede
RETRY_COUNT = 3                 # Número de tentativas antes de falhar

def inicializar_socket(group: str = MULTICAST_GROUP, port: int = MULTICAST_PORT,
                       timeout: int = TIMEOUT, reuseaddr: bool = True,
                       reuseport: bool = False):
    """
    Cria e configura socket UDP para comunicação multicast.
    
    Configurações aplicadas:
        - AF_INET + SOCK_DGRAM + IPPROTO_UDP: Socket UDP IPv4
        - SO_REUSEADDR: Permite múltiplos processos na mesma porta (crucial para
          executar Alice, Bob e Atacante simultaneamente na mesma máquina)
        - IP_ADD_MEMBERSHIP: Registra interesse no grupo multicast especificado
        - bind(('', port)): Escuta em todas as interfaces na porta especificada
        - settimeout(): Evita bloqueio infinito em recv()
    
    Args:
        group: Endereço IP do grupo multicast (padrão: 239.1.1.1)
        port: Porta UDP (padrão: 5007)
        timeout: Timeout em segundos para operações de rede
        reuseaddr: Habilita SO_REUSEADDR (necessário para múltiplos processos)
        reuseport: Habilita SO_REUSEPORT se disponível (Linux/macOS)
    
    Returns:
        Socket configurado ou None em caso de erro
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)

        if reuseaddr:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if reuseport:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except Exception:
                pass

        sock.bind(('', port))

        # Join multicast group on all interfaces
        try:
            mreq = struct.pack("4sl", socket.inet_aton(group), socket.INADDR_ANY)
        except Exception:
            # fallback para pack com duas strings (compatibilidade)
            mreq = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton('0.0.0.0'))

        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.settimeout(timeout)

        return sock

    except Exception as e:
        logging.exception("Erro ao inicializar socket multicast: %s", e)
        return None


def enviar_json(sock, obj: dict, group: str = MULTICAST_GROUP, port: int = MULTICAST_PORT):
    """
    Serializa dicionário Python para JSON e envia via multicast UDP.
    
    O uso de JSON facilita:
        - Debugging (formato legível)
        - Extensibilidade (fácil adicionar campos)
        - Interoperabilidade (outros programas podem entender)
    
    Args:
        sock: Socket UDP configurado
        obj: Dicionário a ser enviado (será convertido para JSON)
        group: Endereço do grupo multicast destino
        port: Porta destino
    """
    try:
        payload = json.dumps(obj).encode('utf-8')
        sock.sendto(payload, (group, port))
    except Exception as e:
        logging.exception("Falha ao enviar objeto JSON via multicast: %s", e)


def receber_json(sock, timeout: Optional[int] = None, buffer_size: int = BUFFER_SIZE) -> Optional[Dict]:
    """
    Recebe mensagem UDP do grupo multicast e desserializa de JSON para dict.
    
    Tratamento de erros:
        - socket.timeout/TimeoutError: Retorna None (nenhuma mensagem recebida)
        - JSONDecodeError: Retorna None (mensagem malformada)
        - OSError: Retorna None (erro de rede genérico)
    
    Args:
        sock: Socket UDP configurado
        timeout: Timeout opcional (sobrescreve temporariamente o timeout do socket)
        buffer_size: Tamanho máximo da mensagem a receber
    
    Returns:
        Dicionário deserializado ou None em caso de erro/timeout
    """
    prev_timeout = None
    try:
        if timeout is not None:
            prev_timeout = sock.gettimeout()
            sock.settimeout(timeout)

        data, addr = sock.recvfrom(buffer_size)
        text = data.decode('utf-8')
        return json.loads(text)

    except (socket.timeout, TimeoutError, OSError):
        return None
    except json.JSONDecodeError as e:
        logging.warning("Falha ao decodificar JSON recebido: %s", e)
        return None
    except Exception as e:
        logging.exception("Erro ao receber mensagem do socket: %s", e)
        return None
    finally:
        if timeout is not None and prev_timeout is not None:
            try:
                sock.settimeout(prev_timeout)
            except Exception:
                pass


def receber_json_com_retries(sock, retries: int = RETRY_COUNT, delay: float = 0.5, timeout: Optional[int] = None):
    """
    Tenta receber mensagem JSON múltiplas vezes antes de desistir.
    
    Útil em cenários onde:
        - Mensagens podem chegar fora de ordem
        - Há delay de rede ou processamento
        - Queremos aumentar chance de recebimento sem travar indefinidamente
    
    Args:
        sock: Socket UDP configurado
        retries: Número máximo de tentativas
        delay: Intervalo em segundos entre tentativas
        timeout: Timeout por tentativa individual
    
    Returns:
        Dicionário recebido ou None se todas as tentativas falharem
    """
    attempt = 0
    while attempt < retries:
        attempt += 1
        obj = receber_json(sock, timeout=timeout)
        if obj is not None:
            return obj
        time.sleep(delay)
    return None


def make_message(msg_type: str, sender: str, **fields) -> dict:
    """
    Factory genérica para criar mensagens no formato do protocolo.
    
    Todas as mensagens têm campos obrigatórios 'type' e 'sender', permitindo
    que receptores identifiquem o tipo de mensagem e filtrem loopback.
    
    Args:
        msg_type: Tipo da mensagem (ex: "PUBKEY", "CIPHERTEXT")
        sender: Nome do remetente (ex: "Alice", "Bob")
        **fields: Campos adicionais específicos do tipo de mensagem
    
    Returns:
        Dicionário representando a mensagem
    """
    m = {"type": msg_type, "sender": sender}
    m.update(fields)
    return m


def make_pubkey_msg(sender: str, value: int) -> dict:
    """
    Cria mensagem de chave pública (PUBKEY) para troca Diffie-Hellman.
    
    Args:
        sender: Nome do remetente
        value: Valor da chave pública (A ou B)
    
    Returns:
        Dicionário no formato {"type": "PUBKEY", "sender": ..., "value": ...}
    """
    return make_message("PUBKEY", sender, value=int(value))


def make_ciphertext_msg(sender: str, payload: str, filename: Optional[str] = None) -> dict:
    """
    Cria mensagem de texto cifrado (CIPHERTEXT).
    
    Args:
        sender: Nome do remetente
        payload: Texto cifrado (resultado de caesar_encrypt)
        filename: Nome de arquivo opcional (para futura transferência de arquivos)
    
    Returns:
        Dicionário no formato {"type": "CIPHERTEXT", "sender": ..., "payload": ...}
    """
    m = make_message("CIPHERTEXT", sender, payload=payload)
    if filename:
        m["filename"] = filename
    return m


def safe_close(sock):
    """
    Fecha socket de forma segura, ignorando erros.
    
    Útil em blocos finally ou cleanup, onde o socket pode já estar fechado
    ou em estado inválido.
    
    Args:
        sock: Socket a ser fechado
    """
    try:
        sock.close()
    except Exception:
        logging.debug("Erro ao fechar socket (ignorado)")