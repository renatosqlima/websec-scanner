package com.websecscanner.scan;

public class ReportNotReadyException extends RuntimeException {

    public ReportNotReadyException() {
        super("O relatório em PDF fica disponível quando o scan termina com sucesso.");
    }
}
