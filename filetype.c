#include <stdio.h>
#include <string.h>
#include <ctype.h>

#define READ_SIZE 512

struct sig {
    const char *name;        // type name
    const char *exts;        // allowed extensions, spaces around each
    int offset;              // where the signature starts in the file
    unsigned char bytes[8];  // magic bytes
    int len;                 // how many bytes to compare
};

struct sig sigs[] = {
    { "PNG image",             " png ",                            0, {0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A}, 8 },
    { "JPEG image",            " jpg jpeg jpe ",                   0, {0xFF,0xD8,0xFF},                          3 },
    { "GIF image",             " gif ",                            0, {0x47,0x49,0x46,0x38},                     4 },
    { "BMP image",             " bmp ",                            0, {0x42,0x4D},                               2 },
    { "WEBP image",            " webp ",                           8, {0x57,0x45,0x42,0x50},                     4 },
    { "ICO icon",              " ico ",                            0, {0x00,0x00,0x01,0x00},                     4 },
    { "PDF document",          " pdf ",                            0, {0x25,0x50,0x44,0x46},                     4 },
    { "ZIP (also office/apk)", " zip docx xlsx pptx odt apk jar ", 0, {0x50,0x4B,0x03,0x04},                     4 },
    { "RAR archive",           " rar ",                            0, {0x52,0x61,0x72,0x21,0x1A,0x07},           6 },
    { "7z archive",            " 7z ",                             0, {0x37,0x7A,0xBC,0xAF,0x27,0x1C},           6 },
    { "GZIP archive",          " gz tgz ",                         0, {0x1F,0x8B},                               2 },
    { "XZ archive",            " xz ",                             0, {0xFD,0x37,0x7A,0x58,0x5A,0x00},           6 },
    { "BZIP2 archive",         " bz2 ",                            0, {0x42,0x5A,0x68},                          3 },
    { "Linux program (ELF)",   " elf so o out ",                   0, {0x7F,0x45,0x4C,0x46},                     4 },
    { "Windows program (EXE)", " exe dll sys ",                    0, {0x4D,0x5A},                               2 },
    { "Java class",            " class ",                          0, {0xCA,0xFE,0xBA,0xBE},                     4 },
    { "MP3 audio (ID3)",       " mp3 ",                            0, {0x49,0x44,0x33},                          3 },
    { "MP3 audio",             " mp3 ",                            0, {0xFF,0xFB},                               2 },
    { "WAV audio",             " wav ",                            8, {0x57,0x41,0x56,0x45},                     4 },
    { "OGG audio",             " ogg oga ",                        0, {0x4F,0x67,0x67,0x53},                     4 },
    { "FLAC audio",            " flac ",                           0, {0x66,0x4C,0x61,0x43},                     4 },
    { "MP4 video",             " mp4 m4a m4v mov ",                4, {0x66,0x74,0x79,0x70},                     4 },
    { "AVI video",             " avi ",                            8, {0x41,0x56,0x49,0x20},                     4 },
    { "MKV/WebM video",        " mkv webm ",                       0, {0x1A,0x45,0xDF,0xA3},                     4 },
    { "SQLite database",       " sqlite db sqlite3 ",              0, {0x53,0x51,0x4C,0x69,0x74,0x65},           6 },
    { "Shell script (#!)",     " sh bash py pl ",                  0, {0x23,0x21},                               2 },
};

const char *innocent_exts = " pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif mp3 mp4 zip ";

void get_ext(const char *dot, char *out, int size){
    int l = 0;
    while (dot[l + 1] != '\0' && l < size - 1){
        out[l] = tolower((unsigned char)dot[l + 1]);
        l++;
    }
    out[l] = '\0';
}

int looks_like_text(unsigned char *buf, int n){
    if (n == 0){
        return 0;
    }
    for (int i = 0; i < n; i++){
        unsigned char c = buf[i];
        if (c >= 128){                       // UTF-8 letters
            continue;
        }
        if (!isprint(c) && c != '\n' && c != '\r' && c != '\t'){
            return 0;
        }
    }
    return 1;
}

void check_double_ext(const char *name){
    const char *base = strrchr(name, '/');
    if (base == NULL){
        base = name;
    } else {
        base++;
    }
    const char *last = strrchr(base, '.');
    if (last == NULL){
        return;
    }
    const char *prev = NULL;
    for (const char *p = base; p < last; p++){
        if (*p == '.'){
            prev = p;
        }
    }
    if (prev == NULL || prev == base){
        return;
    }
    char inner[16];
    int l = 0;
    for (const char *p = prev + 1; p < last && l < 15; p++){
        inner[l] = tolower((unsigned char)*p);
        l++;
    }
    inner[l] = '\0';

    char key[20];
    snprintf(key, sizeof(key), " %s ", inner);
    if (strstr(innocent_exts, key) != NULL){
        printf("  WARNING: double extension - looks like .%s but is really .%s\n", inner, last + 1);
    }
}

int check_file(const char *path){
    printf("%s\n", path);

    FILE *fp = fopen(path, "rb");
    if (fp == NULL){
        printf("  error: can't open file\n\n");
        return 0;
    }
    unsigned char buf[READ_SIZE];
    int n = fread(buf, 1, READ_SIZE, fp);
    fclose(fp);

    printf("  bytes: ");
    for (int i = 0; i < n && i < 16; i++){
        printf("%02X ", buf[i]);
    }
    printf("\n");

    int suspicious = 0;
    int found = -1;
    for (int k = 0; k < (int)(sizeof(sigs) / sizeof(sigs[0])); k++){
        if (n < sigs[k].offset + sigs[k].len){
            continue;
        }
        int ok = 1;
        for (int j = 0; j < sigs[k].len; j++){
            if (buf[sigs[k].offset + j] != sigs[k].bytes[j]){
                ok = 0;
                break;
            }
        }
        if (ok == 1){
            found = k;
            break;
        }
    }

    const char *base = strrchr(path, '/');
    base = (base == NULL) ? path : base + 1;
    const char *dot = strrchr(base, '.');

    if (found == -1){
        if (looks_like_text(buf, n)){
            printf("  type: probably text\n");
        } else if (n == 0){
            printf("  type: empty file\n");
        } else {
            printf("  type: unknown\n");
        }
    } else {
        printf("  type: %s\n", sigs[found].name);
        if (dot == NULL || dot == base){
            printf("  extension: none\n");
        } else {
            char ext[16];
            get_ext(dot, ext, sizeof(ext));
            char key[20];
            snprintf(key, sizeof(key), " %s ", ext);
            if (strstr(sigs[found].exts, key) == NULL){
                printf("  WARNING: name says .%s but content is %s\n", ext, sigs[found].name);
                suspicious = 1;
            } else {
                printf("  extension: .%s matches\n", ext);
            }
        }
    }

    check_double_ext(path);
    printf("\n");
    return suspicious;
}

int main(int argc, char *argv[]){
    if (argc < 2){
        printf("usage: filetype <file> [more files...]\n");
        return 1;
    }
    int bad = 0;
    for (int i = 1; i < argc; i++){
        bad += check_file(argv[i]);
    }
    if (argc > 2){
        printf("checked %d files, %d with a lying extension\n", argc - 1, bad);
    }
    return 0;
}
