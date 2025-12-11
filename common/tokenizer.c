#include "tokenizer.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_delim(char c) { return c == '.' || c == '!' || c == '?'; }

static char *strndup0(const char *s, size_t n)
{
    char *p = (char *)malloc(n + 1);
    if (!p)
        return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static void sentence_free(Sentence *s)
{
    if (!s)
        return;
    for (size_t i = 0; i < s->count; i++)
        free(s->words[i]);
    free(s->words);
    s->words = NULL;
    s->count = 0;
}

void doc_free(Doc *doc)
{
    if (!doc)
        return;
    for (size_t i = 0; i < doc->count; i++)
        sentence_free(&doc->sentences[i]);
    free(doc->sentences);
    doc->sentences = NULL;
    doc->count = 0;
}

int doc_from_text(const char *text, Doc *out)
{
    memset(out, 0, sizeof(*out));
    if (!text)
        return 0;
    size_t capS = 8;
    out->sentences = (Sentence *)calloc(capS, sizeof(Sentence));
    if (!out->sentences)
        return -1;
    out->count = 0;
    Sentence cur = {0};
    size_t capW = 8;
    cur.words = (char **)malloc(sizeof(char *) * capW);
    if (!cur.words)
    {
        free(out->sentences);
        return -1;
    }
    const char *p = text;
    while (*p)
    {
        while (*p == ' ')
            p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t')
            p++;
        if (p > start)
        {
            size_t len = (size_t)(p - start);
            if (cur.count == capW)
            {
                capW *= 2;
                char **nw = realloc(cur.words, sizeof(char *) * capW);
                if (!nw)
                {
                    sentence_free(&cur);
                    doc_free(out);
                    return -1;
                }
                cur.words = nw;
            }
            cur.words[cur.count++] = strndup0(start, len);
            // If word contains delimiter, end sentence
            int has_delim = 0;
            for (size_t i = 0; i < len; i++)
            {
                if (is_delim(cur.words[cur.count - 1][i]))
                {
                    has_delim = 1;
                    break;
                }
            }
            if (has_delim)
            {
                if (out->count == capS)
                {
                    capS *= 2;
                    Sentence *ns = realloc(out->sentences, sizeof(Sentence) * capS);
                    if (!ns)
                    {
                        sentence_free(&cur);
                        doc_free(out);
                        return -1;
                    }
                    out->sentences = ns;
                }
                out->sentences[out->count++] = cur;
                cur.words = (char **)malloc(sizeof(char *) * 8);
                cur.count = 0;
                capW = 8;
                if (!cur.words)
                {
                    doc_free(out);
                    return -1;
                }
            }
        }
        while (*p == ' ')
            p++;
        if (*p == '\n')
            p++;
    }
    // If last sentence not ended by delimiter, still add it if has words
    if (cur.count > 0)
    {
        if (out->count == capS)
        {
            capS *= 2;
            Sentence *ns = realloc(out->sentences, sizeof(Sentence) * capS);
            if (!ns)
            {
                sentence_free(&cur);
                doc_free(out);
                return -1;
            }
            out->sentences = ns;
        }
        out->sentences[out->count++] = cur;
        cur.words = NULL;
        cur.count = 0;
    }
    else
    {
        sentence_free(&cur);
    }
    return 0;
}

char *doc_to_text(const Doc *doc)
{
    size_t cap = 256, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    buf[0] = '\0';
    for (size_t s = 0; s < doc->count; s++)
    {
        for (size_t w = 0; w < doc->sentences[s].count; w++)
        {
            const char *word = doc->sentences[s].words[w];
            size_t wl = strlen(word);
            if (len + wl + 2 >= cap)
            {
                cap *= 2;
                char *nb = realloc(buf, cap);
                if (!nb)
                {
                    free(buf);
                    return NULL;
                }
                buf = nb;
            }
            memcpy(buf + len, word, wl);
            len += wl;
            if (w + 1 < doc->sentences[s].count)
                buf[len++] = ' ';
        }
        if (s + 1 < doc->count)
            buf[len++] = ' ';
    }
    buf[len] = '\0';
    return buf;
}

int doc_write_insert(Doc *doc, size_t sentence_index, size_t word_index, const char *content)
{
    if (sentence_index >= doc->count)
        return -1;
    Sentence *s = &doc->sentences[sentence_index];
    if (word_index > s->count)
        return -2;
    // insert word at position word_index
    char **nw = (char **)realloc(s->words, sizeof(char *) * (s->count + 1));
    if (!nw)
        return -3;
    s->words = nw;
    memmove(&s->words[word_index + 1], &s->words[word_index], sizeof(char *) * (s->count - word_index));
    const char *src = content ? content : "";
    s->words[word_index] = strndup0(src, strlen(src));
    s->count++;
    return 0;
}

int doc_write_replace(Doc *doc, size_t sentence_index, size_t word_index, const char *content)
{
    if (sentence_index >= doc->count)
        return -1;
    Sentence *s = &doc->sentences[sentence_index];
    if (word_index >= s->count)
        return -2;
    // replace word at position word_index
    const char *src = content ? content : "";
    char *nw = strndup0(src, strlen(src));
    if (!nw)
        return -3;
    free(s->words[word_index]);
    s->words[word_index] = nw;
    return 0;
}
