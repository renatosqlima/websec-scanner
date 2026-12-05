package com.websecscanner.security;

/** Why a target URL was refused. Messages are user-facing (pt-BR). */
public enum RejectionReason {
    INVALID_URL("A URL informada é inválida."),
    UNSUPPORTED_SCHEME("Só são aceitas URLs http:// ou https://."),
    CREDENTIALS_NOT_ALLOWED("A URL não pode conter usuário ou senha."),
    PORT_NOT_ALLOWED("Só são aceitas as portas 80 e 443."),
    IP_LITERAL_NOT_ALLOWED("Informe um domínio, não um endereço IP."),
    INVALID_HOST("O domínio informado é inválido."),
    UNRESOLVABLE_HOST("Não foi possível resolver o domínio informado."),
    BLOCKED_ADDRESS("O domínio aponta para um endereço interno ou reservado, que não pode ser analisado."),
    TOO_MANY_REDIRECTS("O site redirecionou vezes demais.");

    private final String message;

    RejectionReason(String message) {
        this.message = message;
    }

    public String message() {
        return message;
    }
}
