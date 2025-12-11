#ifndef COMMON_TOKENIZER_H
#define COMMON_TOKENIZER_H

#include <stddef.h>

typedef struct {
    char **words;
    size_t count;
} Sentence;

typedef struct {
    Sentence *sentences;
    size_t count;
} Doc;

// Build and free
int doc_from_text(const char *text, Doc *out);
char *doc_to_text(const Doc *doc); // malloc'd string
void doc_free(Doc *doc);

// Apply a write operation: insert content (as a single word) at word_index
// and if content contains a sentence delimiter, split sentence after insertion
// Returns 0 on success, <0 on error (bounds)
int doc_write_insert(Doc *doc, size_t sentence_index, size_t word_index, const char *content);

// Replace the word at word_index with content (single token). If content contains
// a sentence delimiter (. ! ?), split the sentence right after this word, moving
// the trailing words into a new sentence inserted at sentence_index+1.
// Returns 0 on success, <0 on error (bounds)
int doc_write_replace(Doc *doc, size_t sentence_index, size_t word_index, const char *content);

#endif // COMMON_TOKENIZER_H
