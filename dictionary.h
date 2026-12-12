#ifndef DICTIONARY_H
#define DICTIONARY_H

#include <stddef.h>

typedef struct {
    const char *hex;
    const char *translation;
} DictionaryEntry;

/* PDF metadata: UTF-16BE, including BOM. */
static const DictionaryEntry dictionary[] = {
    {
        "FE FF 00 6D 00 50 00 44 00 46 00 20 00 38 00 2E 00 32 00 2E 00 34",
        "mPDF 8.2.4"
    },
    {
        "FE FF 00 44 00 72 00 69 00 76 00 65 00 73",
        "Drives"
    }
};

#define DICTIONARY_COUNT (sizeof(dictionary) / sizeof(dictionary[0]))

#endif /* DICTIONARY_H */