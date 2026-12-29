package com.example.uberprojectauthservice;

import java.util.List;
import java.util.Locale;

/** What emails and text messages are written in. The apps have the same ones. */
final class Languages {

    static final String ENGLISH = "en";
    static final List<String> ALL = List.of(ENGLISH, "hi", "ar");

    private Languages() {
    }

    /** English if there is nothing in the language that was asked for. */
    static String of(Locale locale) {
        return ALL.contains(locale.getLanguage()) ? locale.getLanguage() : ENGLISH;
    }
}
