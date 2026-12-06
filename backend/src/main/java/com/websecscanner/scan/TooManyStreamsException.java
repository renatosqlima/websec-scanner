package com.websecscanner.scan;

public class TooManyStreamsException extends RuntimeException {

    public TooManyStreamsException() {
        super("Muitas conexões de acompanhamento abertas. A página continua atualizando sozinha.");
    }
}
