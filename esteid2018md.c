/*
 * esteid2018md.c - Minimal, zero-dependency, AppContainer-safe Windows Smart Card
 * Minidriver (CardMod v6) for Estonian ID-cards (EstEID 2018 / IDEMIA Cosmo v8 & Cosmo X).
 *
 * Imports ONLY: KERNEL32.dll, WinSCard.dll, CRYPT32.dll (plus CRT).
 * No COMCTL32, no WTSAPI32, no SHELL32, no disk I/O, no registry access, no UI threads.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winscard.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdint.h>
#include <string.h>

/* SAL annotation shims for MinGW / Clang compatibility with Microsoft cardmod.h */
#if defined(__GNUC__) || defined(__clang__)
#ifndef __in
#define __in
#endif
#ifndef __in_opt
#define __in_opt
#endif
#ifndef __in_bcount
#define __in_bcount(x)
#endif
#ifndef __in_bcount_opt
#define __in_bcount_opt(x)
#endif
#ifndef __out
#define __out
#endif
#ifndef __out_opt
#define __out_opt
#endif
#ifndef __out_bcount
#define __out_bcount(x)
#endif
#ifndef __out_bcount_opt
#define __out_bcount_opt(x)
#endif
#ifndef __out_bcount_part_opt
#define __out_bcount_part_opt(x,y)
#endif
#ifndef __out_ecount
#define __out_ecount(x)
#endif
#ifndef __inout
#define __inout
#endif
#ifndef __inout_opt
#define __inout_opt
#endif
#ifndef __inout_bcount_opt
#define __inout_bcount_opt(x)
#endif
#ifndef __deref
#define __deref
#endif
#ifndef __deref_out_bcount
#define __deref_out_bcount(x)
#endif
#ifndef __deref_out_bcount_opt
#define __deref_out_bcount_opt(x)
#endif
#ifndef __deref_opt_inout_bcount_part_opt
#define __deref_opt_inout_bcount_part_opt(x,y)
#endif
#ifndef __struct_bcount
#define __struct_bcount(x)
#endif
#ifndef __success
#define __success(x)
#endif
#ifndef _Printf_format_string_
#define _Printf_format_string_
#endif
#endif

#include "cardmod_min.h"

#ifndef BCRYPT_ECDSA_PUBLIC_P384_MAGIC
#define BCRYPT_ECDSA_PUBLIC_P384_MAGIC 0x33534345
#endif

#ifndef SCARD_E_NO_KEY_CONTAINER
#define SCARD_E_NO_KEY_CONTAINER ((DWORD)0x80100030L)
#endif

#ifndef ERROR_REVISION_MISMATCH
#define ERROR_REVISION_MISMATCH 1306L
#endif

#ifndef CP_KEY_IMPORT_SUPPORT
#define CP_KEY_IMPORT_SUPPORT L"Key Import Support"
#endif

#define ESTEID_MAX_CERT_SIZE 4096
#define ESTEID_READ_CHUNK    0xC0 /* 192 bytes: safe on Cosmo v8, Cosmo X, and Alcor readers */
#define ESTEID_P384_COORD    48
#define ESTEID_P384_PUB_LEN  96
#define ESTEID_P384_SIG_LEN  96

static const BYTE IASECC_AID[16] = {
    0xA0, 0x00, 0x00, 0x00, 0x77, 0x01, 0x08, 0x00,
    0x07, 0x00, 0x00, 0xFE, 0x00, 0x00, 0x01, 0x00
};

static const BYTE THALES_AID[12] = {
    0xA0, 0x00, 0x00, 0x00, 0x63, 0x50,
    0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35
};

typedef struct _ESTEID_CTX {
    DWORD dwProtocol;
    BOOL  bIs2025;
    char  szDocNr[24];
    DWORD cbDocNr;
    BYTE  cardId[16];
    WCHAR wszContainerName[MAX_CONTAINER_NAME_LEN + 1];
    BYTE  certDer[ESTEID_MAX_CERT_SIZE];
    DWORD cbCertDer;
    BYTE  pubXY[ESTEID_P384_PUB_LEN];
    BOOL  bHasCert;
    HWND  hwndParent;
} ESTEID_CTX;

/* -------------------------------------------------------------------------- */
/* Low-level PC/SC APDU helpers                                               */
/* -------------------------------------------------------------------------- */

static LPCSCARD_IO_REQUEST get_pci(DWORD dwProtocol) {
    return (dwProtocol == SCARD_PROTOCOL_T0) ? SCARD_PCI_T0 : SCARD_PCI_T1;
}

static DWORD detect_protocol(SCARDHANDLE hCard, DWORD *pdwProto) {
    WCHAR wszReader[256];
    DWORD cchReader = 256;
    DWORD dwState = 0;
    DWORD dwProto = SCARD_PROTOCOL_T1;
    BYTE  atr[64];
    DWORD cbAtr = sizeof(atr);

    LONG rc = SCardStatusW(hCard, wszReader, &cchReader, &dwState, &dwProto, atr, &cbAtr);
    if (rc == SCARD_S_SUCCESS && (dwProto == SCARD_PROTOCOL_T0 || dwProto == SCARD_PROTOCOL_T1)) {
        *pdwProto = dwProto;
    } else {
        *pdwProto = SCARD_PROTOCOL_T1;
    }
    return SCARD_S_SUCCESS;
}

/*
 * Transmit one short APDU, automatically handling SW1=0x6C (wrong Le)
 * and SW1=0x61 (GET RESPONSE chaining).
 */
static DWORD send_apdu(
    PCARD_DATA pCardData,
    const BYTE *cmd, DWORD cmdLen,
    BYTE *resp, DWORD *pRespLen,
    WORD *pSw)
{
    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    LPCSCARD_IO_REQUEST pci = get_pci(ctx ? ctx->dwProtocol : SCARD_PROTOCOL_T1);
    BYTE localCmd[300];
    BYTE rx[300];
    DWORD rxLen;
    LONG rc;
    DWORD outCap = pRespLen ? *pRespLen : 0;
    DWORD outPos = 0;

    if (cmdLen > sizeof(localCmd)) return SCARD_E_INVALID_PARAMETER;
    memcpy(localCmd, cmd, cmdLen);

    rxLen = sizeof(rx);
    rc = SCardTransmit(pCardData->hScard, pci, localCmd, cmdLen, NULL, rx, &rxLen);
    if (rc != SCARD_S_SUCCESS) {
        if (pSw) *pSw = 0;
        return (DWORD)rc;
    }
    if (rxLen < 2) {
        if (pSw) *pSw = 0;
        return SCARD_F_COMM_ERROR;
    }

    BYTE sw1 = rx[rxLen - 2];
    BYTE sw2 = rx[rxLen - 1];

    /* Handle 6C XX (wrong Le) by retrying with exact Le = sw2 */
    if (sw1 == 0x6C && cmdLen >= 5) {
        localCmd[cmdLen - 1] = sw2;
        rxLen = sizeof(rx);
        rc = SCardTransmit(pCardData->hScard, pci, localCmd, cmdLen, NULL, rx, &rxLen);
        if (rc != SCARD_S_SUCCESS) {
            if (pSw) *pSw = 0;
            return (DWORD)rc;
        }
        if (rxLen < 2) {
            if (pSw) *pSw = 0;
            return SCARD_F_COMM_ERROR;
        }
        sw1 = rx[rxLen - 2];
        sw2 = rx[rxLen - 1];
    }

    DWORD dataLen = rxLen - 2;
    if (resp && dataLen > 0) {
        if (outPos + dataLen > outCap) return SCARD_E_INSUFFICIENT_BUFFER;
        memcpy(resp + outPos, rx, dataLen);
        outPos += dataLen;
    }

    /* Handle 61 XX (more response bytes available via GET RESPONSE) */
    int guard = 0;
    while (sw1 == 0x61 && guard++ < 16) {
        BYTE getResp[5] = { 0x00, 0xC0, 0x00, 0x00, sw2 };
        rxLen = sizeof(rx);
        rc = SCardTransmit(pCardData->hScard, pci, getResp, sizeof(getResp), NULL, rx, &rxLen);
        if (rc != SCARD_S_SUCCESS) {
            if (pSw) *pSw = 0;
            return (DWORD)rc;
        }
        if (rxLen < 2) {
            if (pSw) *pSw = 0;
            return SCARD_F_COMM_ERROR;
        }
        sw1 = rx[rxLen - 2];
        sw2 = rx[rxLen - 1];
        dataLen = rxLen - 2;
        if (resp && dataLen > 0) {
            if (outPos + dataLen > outCap) return SCARD_E_INSUFFICIENT_BUFFER;
            memcpy(resp + outPos, rx, dataLen);
            outPos += dataLen;
        }
    }

    if (pRespLen) *pRespLen = outPos;
    if (pSw) *pSw = (WORD)((sw1 << 8) | sw2);
    return SCARD_S_SUCCESS;
}

static DWORD select_aid_bytes(PCARD_DATA pCardData, const BYTE *aid, BYTE aidLen) {
    BYTE cmd[24];
    WORD sw = 0;
    BYTE resp[64];
    DWORD respLen = sizeof(resp);
    DWORD rc;

    if (aidLen > 16) return SCARD_E_INVALID_PARAMETER;

    /* Try SELECT AID with P2=0x0C (no FCI) first */
    cmd[0] = 0x00; cmd[1] = 0xA4; cmd[2] = 0x04; cmd[3] = 0x0C; cmd[4] = aidLen;
    memcpy(cmd + 5, aid, aidLen);
    rc = send_apdu(pCardData, cmd, 5 + aidLen, resp, &respLen, &sw);
    if (rc == SCARD_S_SUCCESS && sw == 0x9000) return SCARD_S_SUCCESS;

    /* Fallback: SELECT AID with P2=0x04, Le=0x00 */
    cmd[3] = 0x04; cmd[5 + aidLen] = 0x00;
    respLen = sizeof(resp);
    rc = send_apdu(pCardData, cmd, 6 + aidLen, resp, &respLen, &sw);
    if (rc != SCARD_S_SUCCESS) return rc;
    return (sw == 0x9000) ? SCARD_S_SUCCESS : SCARD_E_UNKNOWN_CARD;
}

static DWORD esteid_select_active_aid(PCARD_DATA pCardData) {
    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (ctx && ctx->bIs2025) {
        return select_aid_bytes(pCardData, THALES_AID, sizeof(THALES_AID));
    }
    return select_aid_bytes(pCardData, IASECC_AID, sizeof(IASECC_AID));
}

static DWORD esteid_select_mf(PCARD_DATA pCardData) {
    static const BYTE cmd[4] = { 0x00, 0xA4, 0x00, 0x0C };
    WORD sw = 0;
    DWORD rc = send_apdu(pCardData, cmd, sizeof(cmd), NULL, NULL, &sw);
    if (rc != SCARD_S_SUCCESS) return rc;
    return (sw == 0x9000) ? SCARD_S_SUCCESS : SCARD_F_COMM_ERROR;
}

static DWORD esteid_select_df(PCARD_DATA pCardData, BYTE dfHi, BYTE dfLo) {
    BYTE cmd[7] = { 0x00, 0xA4, 0x01, 0x0C, 0x02, dfHi, dfLo };
    WORD sw = 0;
    DWORD rc = send_apdu(pCardData, cmd, sizeof(cmd), NULL, NULL, &sw);
    if (rc != SCARD_S_SUCCESS) return rc;
    return (sw == 0x9000) ? SCARD_S_SUCCESS : SCARD_F_COMM_ERROR;
}

static DWORD esteid_select_ef_by_path(PCARD_DATA pCardData, BYTE p1, const BYTE *path, BYTE pathLen) {
    BYTE cmd[24];
    BYTE resp[128];
    DWORD respLen = sizeof(resp);
    WORD sw = 0;

    if (pathLen == 0 || pathLen > 16) return SCARD_E_INVALID_PARAMETER;
    cmd[0] = 0x00; cmd[1] = 0xA4; cmd[2] = p1; cmd[3] = 0x04; cmd[4] = pathLen;
    memcpy(cmd + 5, path, pathLen);
    cmd[5 + pathLen] = 0x00;

    DWORD rc = send_apdu(pCardData, cmd, 6 + pathLen, resp, &respLen, &sw);
    if (rc != SCARD_S_SUCCESS) return rc;
    return (sw == 0x9000) ? SCARD_S_SUCCESS : SCARD_E_FILE_NOT_FOUND;
}

static DWORD esteid_read_docnr(PCARD_DATA pCardData, ESTEID_CTX *ctx) {
    BYTE buf[32];
    DWORD bufLen = sizeof(buf);
    WORD sw = 0;
    DWORD rc;

    if (ctx->bIs2025) {
        /* EstEID 2025 (Thales): DFDD:5007 contains raw 9-byte ASCII doc number */
        static const BYTE pathDocNr25[4] = { 0xDF, 0xDD, 0x50, 0x07 };
        BYTE cmd25[5] = { 0x00, 0xB0, 0x00, 0x00, 0x09 };

        rc = esteid_select_ef_by_path(pCardData, 0x08, pathDocNr25, sizeof(pathDocNr25));
        if (rc != SCARD_S_SUCCESS) return rc;

        rc = send_apdu(pCardData, cmd25, sizeof(cmd25), buf, &bufLen, &sw);
        if (rc != SCARD_S_SUCCESS || sw != 0x9000 || bufLen == 0) {
            return SCARD_E_UNKNOWN_CARD;
        }
        while (bufLen > 0 && (buf[bufLen - 1] == 0x00 || buf[bufLen - 1] == ' ')) {
            bufLen--;
        }
        if (bufLen == 0 || bufLen >= sizeof(ctx->szDocNr)) return SCARD_E_UNKNOWN_CARD;
        memcpy(ctx->szDocNr, buf, bufLen);
        ctx->szDocNr[bufLen] = '\0';
        ctx->cbDocNr = bufLen;
        return SCARD_S_SUCCESS;
    }

    /* EstEID 2018 (IDEMIA): 3F00:D003 contains ASN.1 OCTET STRING (tag 0x04) */
    static const BYTE pathDocNr[4] = { 0x3F, 0x00, 0xD0, 0x03 };
    BYTE cmd[5] = { 0x00, 0xB0, 0x00, 0x00, 0x0B };

    rc = esteid_select_ef_by_path(pCardData, 0x09, pathDocNr, sizeof(pathDocNr));
    if (rc != SCARD_S_SUCCESS) return rc;

    rc = send_apdu(pCardData, cmd, sizeof(cmd), buf, &bufLen, &sw);
    if (rc != SCARD_S_SUCCESS || sw != 0x9000 || bufLen < 3) {
        return SCARD_E_UNKNOWN_CARD;
    }

    /* Parse ASN.1 OCTET STRING tag 0x04 */
    DWORD i = 0;
    while (i + 2 <= bufLen) {
        if (buf[i] == 0x04) {
            DWORD len = buf[i + 1];
            if (i + 2 + len <= bufLen && len > 0 && len < sizeof(ctx->szDocNr)) {
                memcpy(ctx->szDocNr, buf + i + 2, len);
                ctx->szDocNr[len] = '\0';
                ctx->cbDocNr = len;
                return SCARD_S_SUCCESS;
            }
            break;
        }
        i++;
    }
    return SCARD_E_UNKNOWN_CARD;
}

static DWORD esteid_read_auth_cert(PCARD_DATA pCardData, ESTEID_CTX *ctx) {
    DWORD rc;
    if (ctx->bIs2025) {
        static const BYTE pathCert25[4] = { 0xAD, 0xF1, 0x34, 0x11 };
        rc = esteid_select_ef_by_path(pCardData, 0x08, pathCert25, sizeof(pathCert25));
    } else {
        static const BYTE pathCert18[6] = { 0x3F, 0x00, 0xAD, 0xF1, 0x34, 0x01 };
        rc = esteid_select_ef_by_path(pCardData, 0x09, pathCert18, sizeof(pathCert18));
    }
    if (rc != SCARD_S_SUCCESS) return rc;

    DWORD totalTarget = 0;
    DWORD pos = 0;

    while (pos < ESTEID_MAX_CERT_SIZE) {
        DWORD toRead = ESTEID_READ_CHUNK;
        if (totalTarget > 0 && pos + toRead > totalTarget) {
            toRead = totalTarget - pos;
        }
        if (pos + toRead > ESTEID_MAX_CERT_SIZE) {
            toRead = ESTEID_MAX_CERT_SIZE - pos;
        }
        if (toRead == 0) break;

        BYTE cmd[5] = {
            0x00, 0xB0,
            (BYTE)((pos >> 8) & 0xFF),
            (BYTE)(pos & 0xFF),
            (BYTE)toRead
        };
        BYTE chunk[256];
        DWORD chunkLen = sizeof(chunk);
        WORD sw = 0;

        rc = send_apdu(pCardData, cmd, sizeof(cmd), chunk, &chunkLen, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;

        if (chunkLen > 0) {
            if (pos + chunkLen > ESTEID_MAX_CERT_SIZE) return SCARD_E_INSUFFICIENT_BUFFER;
            memcpy(ctx->certDer + pos, chunk, chunkLen);
            pos += chunkLen;
        }

        /* Determine exact DER X.509 certificate length from outer SEQUENCE header */
        if (totalTarget == 0 && pos >= 4 && ctx->certDer[0] == 0x30) {
            BYTE lb = ctx->certDer[1];
            if (lb == 0x82) {
                totalTarget = 4 + (((DWORD)ctx->certDer[2] << 8) | (DWORD)ctx->certDer[3]);
            } else if (lb == 0x81) {
                totalTarget = 3 + (DWORD)ctx->certDer[2];
            } else if (lb < 0x80) {
                totalTarget = 2 + (DWORD)lb;
            }
            if (totalTarget > ESTEID_MAX_CERT_SIZE) return SCARD_E_INSUFFICIENT_BUFFER;
        }

        if (totalTarget > 0 && pos >= totalTarget) {
            pos = totalTarget;
            break;
        }
        if (sw == 0x6B00 || sw == 0x6282 || chunkLen == 0) {
            break;
        }
        if (sw != 0x9000) {
            return SCARD_F_COMM_ERROR;
        }
    }

    if (pos < 64 || ctx->certDer[0] != 0x30) return SCARD_E_UNKNOWN_CARD;
    ctx->cbCertDer = pos;

    /* Extract P-384 public key (0x04 || X(48) || Y(48)) via CRYPT32 */
    PCCERT_CONTEXT pCert = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        ctx->certDer, ctx->cbCertDer);
    if (!pCert) return SCARD_F_INTERNAL_ERROR;

    DWORD cbPub = pCert->pCertInfo->SubjectPublicKeyInfo.PublicKey.cbData;
    const BYTE *pbPub = pCert->pCertInfo->SubjectPublicKeyInfo.PublicKey.pbData;
    if (cbPub == (1 + ESTEID_P384_PUB_LEN) && pbPub != NULL && pbPub[0] == 0x04) {
        memcpy(ctx->pubXY, pbPub + 1, ESTEID_P384_PUB_LEN);
        ctx->bHasCert = TRUE;
        CertFreeCertificateContext(pCert);
        return SCARD_S_SUCCESS;
    }

    CertFreeCertificateContext(pCert);
    return SCARD_E_UNKNOWN_CARD;
}

static DWORD esteid_get_pin1_retries(PCARD_DATA pCardData, DWORD *pTries) {
    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    BYTE resp[64];
    DWORD respLen = sizeof(resp);
    WORD sw = 0;
    DWORD rc;

    if (ctx && ctx->bIs2025) {
        static const BYTE cmd25[11] = {
            0x00, 0xCB, 0x00, 0xFF, 0x05,
            0xA0, 0x03, 0x83, 0x01, 0x81,
            0x00
        };
        rc = send_apdu(pCardData, cmd25, sizeof(cmd25), resp, &respLen, &sw);
        if (rc != SCARD_S_SUCCESS || sw != 0x9000 || respLen < 6) {
            return SCARD_F_COMM_ERROR;
        }
        for (DWORD i = 0; i + 3 < respLen; i++) {
            if (resp[i] == 0xDF && resp[i + 1] == 0x21 && resp[i + 2] >= 1) {
                if (pTries) *pTries = (DWORD)resp[i + 3];
                return SCARD_S_SUCCESS;
            }
        }
        return SCARD_F_COMM_ERROR;
    }

    static const BYTE cmd[16] = {
        0x00, 0xCB, 0x3F, 0xFF, 0x0A,
        0x4D, 0x08, 0x70, 0x06, 0xBF, 0x81, 0x01, 0x02, 0xA0, 0x80,
        0x00
    };

    rc = esteid_select_mf(pCardData);
    if (rc != SCARD_S_SUCCESS) return rc;

    rc = send_apdu(pCardData, cmd, sizeof(cmd), resp, &respLen, &sw);
    if (rc != SCARD_S_SUCCESS || sw != 0x9000 || respLen < 14) {
        return SCARD_F_COMM_ERROR;
    }
    if (pTries) *pTries = (DWORD)resp[13];
    return SCARD_S_SUCCESS;
}

static int ascii_icmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++; b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

/* -------------------------------------------------------------------------- */
/* CardMod v4 / v5 / v6 callbacks                                             */
/* -------------------------------------------------------------------------- */

static DWORD WINAPI md_CardDeleteContext(__inout PCARD_DATA pCardData) {
    if (!pCardData) return SCARD_E_INVALID_PARAMETER;
    if (pCardData->pvVendorSpecific) {
        SecureZeroMemory(pCardData->pvVendorSpecific, sizeof(ESTEID_CTX));
        pCardData->pfnCspFree(pCardData->pvVendorSpecific);
        pCardData->pvVendorSpecific = NULL;
    }
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardQueryCapabilities(
    __in PCARD_DATA pCardData,
    __inout PCARD_CAPABILITIES pCardCapabilities)
{
    if (!pCardData || !pCardCapabilities) return SCARD_E_INVALID_PARAMETER;
    if (pCardCapabilities->dwVersion != CARD_CAPABILITIES_CURRENT_VERSION &&
        pCardCapabilities->dwVersion != 0)
        return ERROR_REVISION_MISMATCH;

    pCardCapabilities->dwVersion = CARD_CAPABILITIES_CURRENT_VERSION;
    pCardCapabilities->fCertificateCompression = TRUE; /* return raw DER certs */
    pCardCapabilities->fKeyGen = FALSE;                /* read-only card */
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardDeleteContainer(
    __in PCARD_DATA pCardData,
    __in BYTE bContainerIndex,
    __in DWORD dwReserved)
{
    (void)pCardData; (void)bContainerIndex; (void)dwReserved;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardCreateContainer(
    __in PCARD_DATA pCardData,
    __in BYTE bContainerIndex,
    __in DWORD dwFlags,
    __in DWORD dwKeySpec,
    __in DWORD dwKeySize,
    __in PBYTE pbKeyData)
{
    (void)pCardData; (void)bContainerIndex; (void)dwFlags;
    (void)dwKeySpec; (void)dwKeySize; (void)pbKeyData;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardGetContainerInfo(
    __in PCARD_DATA pCardData,
    __in BYTE bContainerIndex,
    __in DWORD dwFlags,
    __inout PCONTAINER_INFO pContainerInfo)
{
    if (!pCardData || !pContainerInfo) return SCARD_E_INVALID_PARAMETER;
    if (dwFlags != 0) return SCARD_E_INVALID_PARAMETER;
    if (pContainerInfo->dwVersion != CONTAINER_INFO_CURRENT_VERSION &&
        pContainerInfo->dwVersion != 0)
        return ERROR_REVISION_MISMATCH;

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx || !ctx->bHasCert) return SCARD_E_NO_KEY_CONTAINER;
    if (bContainerIndex != 0) return SCARD_E_NO_KEY_CONTAINER;

    DWORD cbBlob = sizeof(BCRYPT_ECCKEY_BLOB) + ESTEID_P384_PUB_LEN;
    BCRYPT_ECCKEY_BLOB *blob = (BCRYPT_ECCKEY_BLOB *)pCardData->pfnCspAlloc(cbBlob);
    if (!blob) return SCARD_E_NO_MEMORY;

    blob->dwMagic = BCRYPT_ECDSA_PUBLIC_P384_MAGIC;
    blob->cbKey   = ESTEID_P384_COORD;
    memcpy((BYTE *)blob + sizeof(BCRYPT_ECCKEY_BLOB), ctx->pubXY, ESTEID_P384_PUB_LEN);

    pContainerInfo->dwVersion        = CONTAINER_INFO_CURRENT_VERSION;
    pContainerInfo->dwReserved       = 0;
    pContainerInfo->cbSigPublicKey   = cbBlob;
    pContainerInfo->pbSigPublicKey   = (PBYTE)blob;
    pContainerInfo->cbKeyExPublicKey = 0;
    pContainerInfo->pbKeyExPublicKey = NULL;
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardAuthenticateEx(
    __in PCARD_DATA pCardData,
    __in PIN_ID PinId,
    __in DWORD dwFlags,
    __in_bcount(cbPinData) PBYTE pbPinData,
    __in DWORD cbPinData,
    __deref_out_bcount_opt(*pcbSessionPin) PBYTE *ppbSessionPin,
    __out_opt PDWORD pcbSessionPin,
    __out_opt PDWORD pcAttemptsRemaining)
{
    if (!pCardData) return SCARD_E_INVALID_PARAMETER;
    if (PinId != ROLE_USER) return SCARD_E_INVALID_PARAMETER;
    if (dwFlags & ~(CARD_PIN_SILENT_CONTEXT | CARD_AUTHENTICATE_GENERATE_SESSION_PIN | CARD_AUTHENTICATE_SESSION_PIN))
        return SCARD_E_INVALID_PARAMETER;
    if (dwFlags & (CARD_AUTHENTICATE_GENERATE_SESSION_PIN | CARD_AUTHENTICATE_SESSION_PIN))
        return SCARD_E_UNSUPPORTED_FEATURE;
    if (!pbPinData) return SCARD_E_INVALID_PARAMETER;

    if (ppbSessionPin) *ppbSessionPin = NULL;
    if (pcbSessionPin) *pcbSessionPin = 0;
    if (pcAttemptsRemaining) *pcAttemptsRemaining = (DWORD)-1;

    /* Never waste a card retry counter on out-of-range PIN lengths */
    if (cbPinData < 4 || cbPinData > 12) {
        DWORD tries = (DWORD)-1;
        if (esteid_get_pin1_retries(pCardData, &tries) == SCARD_S_SUCCESS && pcAttemptsRemaining) {
            *pcAttemptsRemaining = tries;
        }
        return SCARD_W_WRONG_CHV;
    }

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx) return SCARD_E_INVALID_PARAMETER;

    DWORD rc;
    BYTE apdu[17];
    apdu[0] = 0x00;
    apdu[1] = 0x20;
    apdu[2] = 0x00;
    apdu[4] = 0x0C; /* 12 bytes */

    if (ctx->bIs2025) {
        /* EstEID 2025 (Thales): PIN1 ref=0x81, 0x00-padded to 12 bytes */
        apdu[3] = 0x81;
        memset(apdu + 5, 0x00, 12);
    } else {
        /* EstEID 2018 (IDEMIA): MF global PIN1 ref=0x01, 0xFF-padded to 12 bytes */
        rc = esteid_select_mf(pCardData);
        if (rc != SCARD_S_SUCCESS) return rc;
        apdu[3] = 0x01;
        memset(apdu + 5, 0xFF, 12);
    }
    memcpy(apdu + 5, pbPinData, cbPinData);

    WORD sw = 0;
    rc = send_apdu(pCardData, apdu, sizeof(apdu), NULL, NULL, &sw);
    SecureZeroMemory(apdu, sizeof(apdu));
    if (rc != SCARD_S_SUCCESS) return rc;

    if (sw == 0x9000) {
        return SCARD_S_SUCCESS;
    }
    if ((sw & 0xFFF0) == 0x63C0) {
        DWORD left = (DWORD)(sw & 0x000F);
        if (pcAttemptsRemaining) *pcAttemptsRemaining = left;
        return (left == 0) ? SCARD_W_CHV_BLOCKED : SCARD_W_WRONG_CHV;
    }
    if (sw == 0x6983) {
        if (pcAttemptsRemaining) *pcAttemptsRemaining = 0;
        return SCARD_W_CHV_BLOCKED;
    }
    return SCARD_W_WRONG_CHV;
}

static DWORD WINAPI md_CardAuthenticatePin(
    __in PCARD_DATA pCardData,
    __in LPWSTR pwszUserId,
    __in_bcount(cbPin) PBYTE pbPin,
    __in DWORD cbPin,
    __out_opt PDWORD pcAttemptsRemaining)
{
    if (!pCardData || !pwszUserId || !pbPin) return SCARD_E_INVALID_PARAMETER;
    if (wcscmp(pwszUserId, wszCARD_USER_USER) != 0) return SCARD_E_INVALID_PARAMETER;
    return md_CardAuthenticateEx(pCardData, ROLE_USER, CARD_PIN_SILENT_CONTEXT,
                                 pbPin, cbPin, NULL, NULL, pcAttemptsRemaining);
}

static DWORD WINAPI md_CardGetChallenge(
    __in PCARD_DATA pCardData,
    __deref_out_bcount(*pcbChallengeData) PBYTE *ppbChallengeData,
    __out PDWORD pcbChallengeData)
{
    (void)pCardData; (void)ppbChallengeData; (void)pcbChallengeData;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardAuthenticateChallenge(
    __in PCARD_DATA pCardData,
    __in_bcount(cbResponseData) PBYTE pbResponseData,
    __in DWORD cbResponseData,
    __out_opt PDWORD pcAttemptsRemaining)
{
    (void)pCardData; (void)pbResponseData; (void)cbResponseData; (void)pcAttemptsRemaining;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardUnblockPin(
    __in PCARD_DATA pCardData,
    __in LPWSTR pwszUserId,
    __in_bcount(cbAuthenticationData) PBYTE pbAuthenticationData,
    __in DWORD cbAuthenticationData,
    __in_bcount(cbNewPinData) PBYTE pbNewPinData,
    __in DWORD cbNewPinData,
    __in DWORD cRetryCount,
    __in DWORD dwFlags)
{
    (void)pCardData; (void)pwszUserId; (void)pbAuthenticationData; (void)cbAuthenticationData;
    (void)pbNewPinData; (void)cbNewPinData; (void)cRetryCount; (void)dwFlags;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardChangeAuthenticator(
    __in PCARD_DATA pCardData,
    __in LPWSTR pwszUserId,
    __in_bcount(cbCurrentAuthenticator) PBYTE pbCurrentAuthenticator,
    __in DWORD cbCurrentAuthenticator,
    __in_bcount(cbNewAuthenticator) PBYTE pbNewAuthenticator,
    __in DWORD cbNewAuthenticator,
    __in DWORD cRetryCount,
    __in DWORD dwFlags,
    __out_opt PDWORD pcAttemptsRemaining)
{
    (void)pCardData; (void)pwszUserId; (void)pbCurrentAuthenticator; (void)cbCurrentAuthenticator;
    (void)pbNewAuthenticator; (void)cbNewAuthenticator; (void)cRetryCount; (void)dwFlags;
    (void)pcAttemptsRemaining;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardDeauthenticateEx(
    __in PCARD_DATA pCardData,
    __in PIN_SET PinId,
    __in DWORD dwFlags)
{
    if (!pCardData) return SCARD_E_INVALID_PARAMETER;
    if (dwFlags != 0) return SCARD_E_INVALID_PARAMETER;
    if (PinId == 0) return SCARD_E_INVALID_PARAMETER;
    /* Re-selecting the active AID resets PIN authentication state */
    return esteid_select_active_aid(pCardData);
}

static DWORD WINAPI md_CardDeauthenticate(
    __in PCARD_DATA pCardData,
    __in LPWSTR pwszUserId,
    __in DWORD dwFlags)
{
    if (!pCardData || !pwszUserId || dwFlags != 0) return SCARD_E_INVALID_PARAMETER;
    if (wcscmp(pwszUserId, wszCARD_USER_USER) != 0) return SCARD_E_INVALID_PARAMETER;
    return md_CardDeauthenticateEx(pCardData, CREATE_PIN_SET(ROLE_USER), 0);
}

static DWORD WINAPI md_CardCreateDirectory(
    __in PCARD_DATA pCardData,
    __in LPSTR pszDirectoryName,
    __in CARD_DIRECTORY_ACCESS_CONDITION AccessCondition)
{
    (void)pCardData; (void)pszDirectoryName; (void)AccessCondition;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardDeleteDirectory(
    __in PCARD_DATA pCardData,
    __in LPSTR pszDirectoryName)
{
    (void)pCardData; (void)pszDirectoryName;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardCreateFile(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __in LPSTR pszFileName,
    __in DWORD cbInitialCreationSize,
    __in CARD_FILE_ACCESS_CONDITION AccessCondition)
{
    (void)pCardData; (void)pszDirectoryName; (void)pszFileName;
    (void)cbInitialCreationSize; (void)AccessCondition;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardWriteFile(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __in LPSTR pszFileName,
    __in DWORD dwFlags,
    __in_bcount(cbData) PBYTE pbData,
    __in DWORD cbData)
{
    (void)pCardData; (void)pszDirectoryName; (void)pszFileName;
    (void)dwFlags; (void)pbData; (void)cbData;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardDeleteFile(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __in LPSTR pszFileName,
    __in DWORD dwFlags)
{
    (void)pCardData; (void)pszDirectoryName; (void)pszFileName; (void)dwFlags;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

/* Virtual CardMod filesystem: root (cardid, cardcf, cardapps) & mscp (cmapfile, ksc00) */
static DWORD get_virtual_file(
    PCARD_DATA pCardData,
    LPCSTR pszDir,
    LPCSTR pszFile,
    PBYTE *ppbOut,
    PDWORD pcbOut,
    CARD_FILE_ACCESS_CONDITION *pAc)
{
    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx || !pszFile || !*pszFile) return SCARD_E_INVALID_PARAMETER;

    BOOL isRoot = (!pszDir || !*pszDir);
    BOOL isMscp = (!isRoot && ascii_icmp(pszDir, "mscp") == 0);

    if (!isRoot && !isMscp) return SCARD_E_DIR_NOT_FOUND;

    if (isRoot) {
        if (ascii_icmp(pszFile, "cardid") == 0) {
            if (pAc) *pAc = EveryoneReadAdminWriteAc;
            if (pcbOut) *pcbOut = 16;
            if (ppbOut) {
                PBYTE p = (PBYTE)pCardData->pfnCspAlloc(16);
                if (!p) return SCARD_E_NO_MEMORY;
                memcpy(p, ctx->cardId, 16);
                *ppbOut = p;
            }
            return SCARD_S_SUCCESS;
        }
        if (ascii_icmp(pszFile, "cardcf") == 0) {
            if (pAc) *pAc = EveryoneReadUserWriteAc;
            if (pcbOut) *pcbOut = sizeof(CARD_CACHE_FILE_FORMAT);
            if (ppbOut) {
                PCARD_CACHE_FILE_FORMAT cf =
                    (PCARD_CACHE_FILE_FORMAT)pCardData->pfnCspAlloc(sizeof(*cf));
                if (!cf) return SCARD_E_NO_MEMORY;
                memset(cf, 0, sizeof(*cf));
                cf->bVersion = CARD_CACHE_FILE_CURRENT_VERSION;
                *ppbOut = (PBYTE)cf;
            }
            return SCARD_S_SUCCESS;
        }
        if (ascii_icmp(pszFile, "cardapps") == 0) {
            static const BYTE apps[8] = { 'm','s','c','p',0,0,0,0 };
            if (pAc) *pAc = EveryoneReadAdminWriteAc;
            if (pcbOut) *pcbOut = sizeof(apps);
            if (ppbOut) {
                PBYTE p = (PBYTE)pCardData->pfnCspAlloc(sizeof(apps));
                if (!p) return SCARD_E_NO_MEMORY;
                memcpy(p, apps, sizeof(apps));
                *ppbOut = p;
            }
            return SCARD_S_SUCCESS;
        }
        return SCARD_E_FILE_NOT_FOUND;
    }

    /* mscp directory */
    if (ascii_icmp(pszFile, "cmapfile") == 0) {
        if (pAc) *pAc = EveryoneReadUserWriteAc;
        if (pcbOut) *pcbOut = sizeof(CONTAINER_MAP_RECORD);
        if (ppbOut) {
            PCONTAINER_MAP_RECORD rec =
                (PCONTAINER_MAP_RECORD)pCardData->pfnCspAlloc(sizeof(*rec));
            if (!rec) return SCARD_E_NO_MEMORY;
            memset(rec, 0, sizeof(*rec));
            memcpy(rec->wszGuid, ctx->wszContainerName, sizeof(rec->wszGuid));
            rec->bFlags = CONTAINER_MAP_VALID_CONTAINER | CONTAINER_MAP_DEFAULT_CONTAINER;
            rec->wSigKeySizeBits = 384;
            rec->wKeyExchangeKeySizeBits = 0;
            *ppbOut = (PBYTE)rec;
        }
        return SCARD_S_SUCCESS;
    }
    if (ascii_icmp(pszFile, "ksc00") == 0 && ctx->bHasCert) {
        if (pAc) *pAc = EveryoneReadUserWriteAc;
        if (pcbOut) *pcbOut = ctx->cbCertDer;
        if (ppbOut) {
            PBYTE p = (PBYTE)pCardData->pfnCspAlloc(ctx->cbCertDer);
            if (!p) return SCARD_E_NO_MEMORY;
            memcpy(p, ctx->certDer, ctx->cbCertDer);
            *ppbOut = p;
        }
        return SCARD_S_SUCCESS;
    }
    return SCARD_E_FILE_NOT_FOUND;
}

static DWORD WINAPI md_CardReadFile(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __in LPSTR pszFileName,
    __in DWORD dwFlags,
    __deref_out_bcount(*pcbData) PBYTE *ppbData,
    __out PDWORD pcbData)
{
    if (!pCardData || !pszFileName || !ppbData || !pcbData || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;
    *ppbData = NULL;
    *pcbData = 0;
    return get_virtual_file(pCardData, pszDirectoryName, pszFileName, ppbData, pcbData, NULL);
}

static DWORD WINAPI md_CardEnumFiles(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __deref_out_bcount(*pdwcbFileName) LPSTR *pmszFileNames,
    __out LPDWORD pdwcbFileName,
    __in DWORD dwFlags)
{
    if (!pCardData || !pmszFileNames || !pdwcbFileName || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;

    BOOL isRoot = (!pszDirectoryName || !*pszDirectoryName);
    BOOL isMscp = (!isRoot && ascii_icmp(pszDirectoryName, "mscp") == 0);
    if (!isRoot && !isMscp) return SCARD_E_DIR_NOT_FOUND;

    static const char rootFiles[] = "cardid\0cardcf\0cardapps\0";
    static const char mscpFiles[] = "cmapfile\0ksc00\0";

    const char *src = isRoot ? rootFiles : mscpFiles;
    DWORD cb = isRoot ? (DWORD)sizeof(rootFiles) : (DWORD)sizeof(mscpFiles);

    LPSTR buf = (LPSTR)pCardData->pfnCspAlloc(cb);
    if (!buf) return SCARD_E_NO_MEMORY;
    memcpy(buf, src, cb);
    *pmszFileNames = buf;
    *pdwcbFileName = cb;
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardGetFileInfo(
    __in PCARD_DATA pCardData,
    __in_opt LPSTR pszDirectoryName,
    __in LPSTR pszFileName,
    __inout PCARD_FILE_INFO pCardFileInfo)
{
    if (!pCardData || !pszFileName || !pCardFileInfo)
        return SCARD_E_INVALID_PARAMETER;
    if (pCardFileInfo->dwVersion != CARD_FILE_INFO_CURRENT_VERSION &&
        pCardFileInfo->dwVersion != 0)
        return ERROR_REVISION_MISMATCH;

    DWORD cbFile = 0;
    CARD_FILE_ACCESS_CONDITION ac = EveryoneReadUserWriteAc;
    DWORD rc = get_virtual_file(pCardData, pszDirectoryName, pszFileName, NULL, &cbFile, &ac);
    if (rc != SCARD_S_SUCCESS) return rc;

    pCardFileInfo->dwVersion       = CARD_FILE_INFO_CURRENT_VERSION;
    pCardFileInfo->cbFileSize      = cbFile;
    pCardFileInfo->AccessCondition = ac;
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardQueryFreeSpace(
    __in PCARD_DATA pCardData,
    __in DWORD dwFlags,
    __inout PCARD_FREE_SPACE_INFO pCardFreeSpaceInfo)
{
    if (!pCardData || !pCardFreeSpaceInfo || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;
    if (pCardFreeSpaceInfo->dwVersion != CARD_FREE_SPACE_INFO_CURRENT_VERSION &&
        pCardFreeSpaceInfo->dwVersion != 0)
        return ERROR_REVISION_MISMATCH;

    pCardFreeSpaceInfo->dwVersion                = CARD_FREE_SPACE_INFO_CURRENT_VERSION;
    pCardFreeSpaceInfo->dwBytesAvailable         = 0;
    pCardFreeSpaceInfo->dwKeyContainersAvailable = 0;
    pCardFreeSpaceInfo->dwMaxKeyContainers       = 1;
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardQueryKeySizes(
    __in PCARD_DATA pCardData,
    __in DWORD dwKeySpec,
    __in DWORD dwFlags,
    __inout PCARD_KEY_SIZES pKeySizes)
{
    if (!pCardData || !pKeySizes || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;
    if (pKeySizes->dwVersion != CARD_KEY_SIZES_CURRENT_VERSION &&
        pKeySizes->dwVersion != 0)
        return ERROR_REVISION_MISMATCH;

    if (dwKeySpec == AT_ECDSA_P384) {
        pKeySizes->dwVersion           = CARD_KEY_SIZES_CURRENT_VERSION;
        pKeySizes->dwMinimumBitlen     = 384;
        pKeySizes->dwDefaultBitlen     = 384;
        pKeySizes->dwMaximumBitlen     = 384;
        pKeySizes->dwIncrementalBitlen = 0;
        return SCARD_S_SUCCESS;
    }
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardSignData(
    __in PCARD_DATA pCardData,
    __inout PCARD_SIGNING_INFO pInfo)
{
    if (!pCardData || !pInfo) return SCARD_E_INVALID_PARAMETER;
    if (pInfo->dwVersion != CARD_SIGNING_INFO_BASIC_VERSION &&
        pInfo->dwVersion != CARD_SIGNING_INFO_CURRENT_VERSION)
        return ERROR_REVISION_MISMATCH;
    if (!pInfo->pbData || pInfo->cbData == 0) return SCARD_E_INVALID_PARAMETER;
    if (pInfo->bContainerIndex != 0) return SCARD_E_NO_KEY_CONTAINER;

    if (pInfo->dwKeySpec != AT_ECDSA_P384 && pInfo->dwKeySpec != AT_SIGNATURE)
        return SCARD_E_UNSUPPORTED_FEATURE;

    pInfo->cbSignedData = ESTEID_P384_SIG_LEN;
    if (pInfo->dwSigningFlags & CARD_BUFFER_SIZE_ONLY) {
        return SCARD_S_SUCCESS;
    }

    /* Prepare 48-byte ECDSA P-384 digest payload:
     *   - <= 48 bytes (e.g. SHA-256 = 32B, SHA-384 = 48B): left-pad with 0x00
     *   - >  48 bytes (e.g. SHA-512 = 64B): truncate to leftmost 48 bytes (FIPS 186-4)
     */
    BYTE hash48[48];
    memset(hash48, 0, sizeof(hash48));
    if (pInfo->cbData <= 48) {
        memcpy(hash48 + (48 - pInfo->cbData), pInfo->pbData, pInfo->cbData);
    } else {
        memcpy(hash48, pInfo->pbData, 48);
    }

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx) return SCARD_E_INVALID_PARAMETER;

    BYTE sig[128];
    DWORD sigLen = sizeof(sig);
    WORD sw = 0;
    DWORD rc;

    if (ctx->bIs2025) {
        /* EstEID 2025 (Thales): MSE:SET (0xB6, alg=0x54, key=0x01) -> PSO:HASH -> PSO:CDS */
        static const BYTE mseSet25[11] = {
            0x00, 0x22, 0x41, 0xB6, 0x06,
            0x80, 0x01, 0x54,
            0x84, 0x01, 0x01
        };
        rc = send_apdu(pCardData, mseSet25, sizeof(mseSet25), NULL, NULL, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (sw == 0x6982) return SCARD_W_SECURITY_VIOLATION;
        if (sw != 0x9000) return SCARD_F_INTERNAL_ERROR;

        BYTE psoHash[5 + 2 + 48];
        psoHash[0] = 0x00;
        psoHash[1] = 0x2A;
        psoHash[2] = 0x90;
        psoHash[3] = 0xA0;
        psoHash[4] = 0x32; /* 50 bytes: 0x90 0x30 + 48-byte digest */
        psoHash[5] = 0x90;
        psoHash[6] = 0x30;
        memcpy(psoHash + 7, hash48, 48);
        rc = send_apdu(pCardData, psoHash, sizeof(psoHash), NULL, NULL, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (sw == 0x6982) return SCARD_W_SECURITY_VIOLATION;
        if (sw != 0x9000) return SCARD_F_INTERNAL_ERROR;

        static const BYTE psoCds[5] = { 0x00, 0x2A, 0x9E, 0x9A, 0x60 };
        rc = send_apdu(pCardData, psoCds, sizeof(psoCds), sig, &sigLen, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (sw == 0x6982) return SCARD_W_SECURITY_VIOLATION;
        if (sw != 0x9000 || sigLen != ESTEID_P384_SIG_LEN) return SCARD_F_INTERNAL_ERROR;
    } else {
        /* EstEID 2018 (IDEMIA): Select MF -> ADF1 (preserves global PIN1) -> MSE:SET -> INTERNAL AUTH */
        rc = esteid_select_mf(pCardData);
        if (rc != SCARD_S_SUCCESS) return rc;

        rc = esteid_select_df(pCardData, 0xAD, 0xF1);
        if (rc != SCARD_S_SUCCESS) return rc;

        static const BYTE mseSet[11] = {
            0x00, 0x22, 0x41, 0xA4, 0x06,
            0x80, 0x01, 0x04,
            0x84, 0x01, 0x81
        };
        rc = send_apdu(pCardData, mseSet, sizeof(mseSet), NULL, NULL, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (sw == 0x6982) return SCARD_W_SECURITY_VIOLATION;
        if (sw != 0x9000) return SCARD_F_INTERNAL_ERROR;

        BYTE intAuth[5 + 48 + 1];
        intAuth[0] = 0x00;
        intAuth[1] = 0x88;
        intAuth[2] = 0x00;
        intAuth[3] = 0x00;
        intAuth[4] = 0x30;
        memcpy(intAuth + 5, hash48, 48);
        intAuth[53] = 0x60; /* Le = 96 */

        rc = send_apdu(pCardData, intAuth, sizeof(intAuth), sig, &sigLen, &sw);
        if (rc != SCARD_S_SUCCESS) return rc;
        if (sw == 0x6982) return SCARD_W_SECURITY_VIOLATION;
        if (sw != 0x9000 || sigLen != ESTEID_P384_SIG_LEN) return SCARD_F_INTERNAL_ERROR;
    }

    PBYTE outSig = (PBYTE)pCardData->pfnCspAlloc(ESTEID_P384_SIG_LEN);
    if (!outSig) return SCARD_E_NO_MEMORY;
    memcpy(outSig, sig, ESTEID_P384_SIG_LEN);

    pInfo->pbSignedData = outSig;
    pInfo->cbSignedData = ESTEID_P384_SIG_LEN;
    return SCARD_S_SUCCESS;
}

static DWORD WINAPI md_CardRSADecrypt(
    __in PCARD_DATA pCardData,
    __inout PCARD_RSA_DECRYPT_INFO pInfo)
{
    (void)pCardData; (void)pInfo;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardConstructDHAgreement(
    __in PCARD_DATA pCardData,
    __inout PCARD_DH_AGREEMENT_INFO pAgreementInfo)
{
    (void)pCardData; (void)pAgreementInfo;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardDeriveKey(
    __in PCARD_DATA pCardData,
    __inout PCARD_DERIVE_KEY pAgreementInfo)
{
    (void)pCardData; (void)pAgreementInfo;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardDestroyDHAgreement(
    __in PCARD_DATA pCardData,
    __in BYTE bSecretAgreementIndex,
    __in DWORD dwFlags)
{
    (void)pCardData; (void)bSecretAgreementIndex; (void)dwFlags;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardGetChallengeEx(
    __in PCARD_DATA pCardData,
    __in PIN_ID PinId,
    __deref_out_bcount(*pcbChallengeData) PBYTE *ppbChallengeData,
    __out PDWORD pcbChallengeData,
    __in DWORD dwFlags)
{
    (void)pCardData; (void)PinId; (void)ppbChallengeData;
    (void)pcbChallengeData; (void)dwFlags;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardChangeAuthenticatorEx(
    __in PCARD_DATA pCardData,
    __in DWORD dwFlags,
    __in PIN_ID dwAuthenticatingPinId,
    __in_bcount(cbAuthenticatingPinData) PBYTE pbAuthenticatingPinData,
    __in DWORD cbAuthenticatingPinData,
    __in PIN_ID dwTargetPinId,
    __in_bcount(cbTargetData) PBYTE pbTargetData,
    __in DWORD cbTargetData,
    __in DWORD cRetryCount,
    __out_opt PDWORD pcAttemptsRemaining)
{
    (void)pCardData; (void)dwFlags; (void)dwAuthenticatingPinId;
    (void)pbAuthenticatingPinData; (void)cbAuthenticatingPinData;
    (void)dwTargetPinId; (void)pbTargetData; (void)cbTargetData;
    (void)cRetryCount; (void)pcAttemptsRemaining;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardGetContainerProperty(
    __in PCARD_DATA pCardData,
    __in BYTE bContainerIndex,
    __in LPCWSTR wszProperty,
    __out_bcount_part_opt(cbData, *pdwDataLen) PBYTE pbData,
    __in DWORD cbData,
    __out PDWORD pdwDataLen,
    __in DWORD dwFlags)
{
    if (!pCardData || !wszProperty || !pbData || !pdwDataLen || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;
    if (bContainerIndex != 0) return SCARD_E_NO_KEY_CONTAINER;

    if (wcscmp(wszProperty, CCP_CONTAINER_INFO) == 0) {
        *pdwDataLen = sizeof(CONTAINER_INFO);
        if (cbData < sizeof(CONTAINER_INFO)) return ERROR_INSUFFICIENT_BUFFER;
        return md_CardGetContainerInfo(pCardData, bContainerIndex, 0, (PCONTAINER_INFO)pbData);
    }
    if (wcscmp(wszProperty, CCP_PIN_IDENTIFIER) == 0) {
        *pdwDataLen = sizeof(PIN_ID);
        if (cbData < sizeof(PIN_ID)) return ERROR_INSUFFICIENT_BUFFER;
        *(PPIN_ID)pbData = ROLE_USER;
        return SCARD_S_SUCCESS;
    }
    return SCARD_E_INVALID_PARAMETER;
}

static DWORD WINAPI md_CardSetContainerProperty(
    __in PCARD_DATA pCardData,
    __in BYTE bContainerIndex,
    __in LPCWSTR wszProperty,
    __in_bcount(cbDataLen) PBYTE pbData,
    __in DWORD cbDataLen,
    __in DWORD dwFlags)
{
    (void)pCardData; (void)bContainerIndex; (void)wszProperty;
    (void)pbData; (void)cbDataLen; (void)dwFlags;
    return SCARD_E_UNSUPPORTED_FEATURE;
}

static DWORD WINAPI md_CardGetProperty(
    __in PCARD_DATA pCardData,
    __in LPCWSTR wszProperty,
    __out_bcount_part_opt(cbData, *pdwDataLen) PBYTE pbData,
    __in DWORD cbData,
    __out PDWORD pdwDataLen,
    __in DWORD dwFlags)
{
    if (!pCardData || !wszProperty || !pbData || !pdwDataLen)
        return SCARD_E_INVALID_PARAMETER;

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx) return SCARD_E_INVALID_PARAMETER;

    if (wcscmp(wszProperty, CP_CARD_FREE_SPACE) == 0) {
        *pdwDataLen = sizeof(CARD_FREE_SPACE_INFO);
        if (cbData < sizeof(CARD_FREE_SPACE_INFO)) return ERROR_INSUFFICIENT_BUFFER;
        return md_CardQueryFreeSpace(pCardData, 0, (PCARD_FREE_SPACE_INFO)pbData);
    }
    if (wcscmp(wszProperty, CP_CARD_CAPABILITIES) == 0) {
        *pdwDataLen = sizeof(CARD_CAPABILITIES);
        if (cbData < sizeof(CARD_CAPABILITIES)) return ERROR_INSUFFICIENT_BUFFER;
        return md_CardQueryCapabilities(pCardData, (PCARD_CAPABILITIES)pbData);
    }
    if (wcscmp(wszProperty, CP_CARD_KEYSIZES) == 0) {
        *pdwDataLen = sizeof(CARD_KEY_SIZES);
        if (cbData < sizeof(CARD_KEY_SIZES)) return ERROR_INSUFFICIENT_BUFFER;
        return md_CardQueryKeySizes(pCardData, dwFlags, 0, (PCARD_KEY_SIZES)pbData);
    }
    if (wcscmp(wszProperty, CP_CARD_READ_ONLY) == 0) {
        *pdwDataLen = sizeof(BOOL);
        if (cbData < sizeof(BOOL)) return ERROR_INSUFFICIENT_BUFFER;
        *(BOOL *)pbData = TRUE;
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_CARD_CACHE_MODE) == 0) {
        *pdwDataLen = sizeof(DWORD);
        if (cbData < sizeof(DWORD)) return ERROR_INSUFFICIENT_BUFFER;
        *(DWORD *)pbData = CP_CACHE_MODE_NO_CACHE;
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_SUPPORTS_WIN_X509_ENROLLMENT) == 0) {
        *pdwDataLen = sizeof(BOOL);
        if (cbData < sizeof(BOOL)) return ERROR_INSUFFICIENT_BUFFER;
        *(BOOL *)pbData = FALSE;
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_CARD_GUID) == 0) {
        *pdwDataLen = 16;
        if (cbData < 16) return ERROR_INSUFFICIENT_BUFFER;
        memcpy(pbData, ctx->cardId, 16);
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_CARD_SERIAL_NO) == 0) {
        *pdwDataLen = ctx->cbDocNr;
        if (cbData < ctx->cbDocNr) return ERROR_INSUFFICIENT_BUFFER;
        memcpy(pbData, ctx->szDocNr, ctx->cbDocNr);
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_CARD_LIST_PINS) == 0) {
        *pdwDataLen = sizeof(PIN_SET);
        if (cbData < sizeof(PIN_SET)) return ERROR_INSUFFICIENT_BUFFER;
        *(PPIN_SET)pbData = CREATE_PIN_SET(ROLE_USER);
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_CARD_PIN_INFO) == 0) {
        *pdwDataLen = sizeof(PIN_INFO);
        if (cbData < sizeof(PIN_INFO)) return ERROR_INSUFFICIENT_BUFFER;
        PPIN_INFO p = (PPIN_INFO)pbData;
        if (p->dwVersion != PIN_INFO_CURRENT_VERSION && p->dwVersion != 0)
            return ERROR_REVISION_MISMATCH;

        if (dwFlags == ROLE_EVERYONE) {
            memset(p, 0, sizeof(*p));
            p->dwVersion = PIN_INFO_CURRENT_VERSION;
            p->PinCachePolicy.dwVersion = PIN_CACHE_POLICY_CURRENT_VERSION;
            p->PinCachePolicy.PinCachePolicyType = PinCacheNone;
            return SCARD_S_SUCCESS;
        }
        if (dwFlags == ROLE_USER) {
            memset(p, 0, sizeof(*p));
            p->dwVersion = PIN_INFO_CURRENT_VERSION;
            p->PinType = AlphaNumericPinType;
            p->PinPurpose = PrimaryCardPin;
            p->dwChangePermission = 0;
            p->dwUnblockPermission = 0;
            p->PinCachePolicy.dwVersion = PIN_CACHE_POLICY_CURRENT_VERSION;
            p->PinCachePolicy.PinCachePolicyType = PinCacheNormal;
            p->PinCachePolicy.dwPinCachePolicyInfo = 0;
            p->dwFlags = 0;
            return SCARD_S_SUCCESS;
        }
        return SCARD_E_INVALID_PARAMETER;
    }
    if (wcscmp(wszProperty, CP_CARD_PIN_STRENGTH_VERIFY) == 0) {
        if (dwFlags != ROLE_USER) return SCARD_E_INVALID_PARAMETER;
        *pdwDataLen = sizeof(DWORD);
        if (cbData < sizeof(DWORD)) return ERROR_INSUFFICIENT_BUFFER;
        *(DWORD *)pbData = CARD_PIN_STRENGTH_PLAINTEXT;
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_KEY_IMPORT_SUPPORT) == 0) {
        *pdwDataLen = sizeof(DWORD);
        if (cbData < sizeof(DWORD)) return ERROR_INSUFFICIENT_BUFFER;
        *(DWORD *)pbData = 0;
        return SCARD_S_SUCCESS;
    }
    return SCARD_E_INVALID_PARAMETER;
}

static DWORD WINAPI md_CardSetProperty(
    __in PCARD_DATA pCardData,
    __in LPCWSTR wszProperty,
    __in_bcount(cbDataLen) PBYTE pbData,
    __in DWORD cbDataLen,
    __in DWORD dwFlags)
{
    if (!pCardData || !wszProperty || dwFlags != 0)
        return SCARD_E_INVALID_PARAMETER;

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pvVendorSpecific;
    if (!ctx) return SCARD_E_INVALID_PARAMETER;

    if (wcscmp(wszProperty, CP_PARENT_WINDOW) == 0) {
        if (pbData && cbDataLen == sizeof(HWND)) {
            ctx->hwndParent = *(HWND *)pbData;
        }
        return SCARD_S_SUCCESS;
    }
    if (wcscmp(wszProperty, CP_PIN_CONTEXT_STRING) == 0) {
        return SCARD_S_SUCCESS;
    }
    return SCARD_E_UNSUPPORTED_FEATURE;
}

/* -------------------------------------------------------------------------- */
/* Entry point: CardAcquireContext                                            */
/* -------------------------------------------------------------------------- */

DWORD WINAPI CardAcquireContext(
    __inout PCARD_DATA pCardData,
    __in DWORD dwFlags)
{
    if (!pCardData) return SCARD_E_INVALID_PARAMETER;
    if (dwFlags != 0) return SCARD_E_INVALID_PARAMETER;
    if (pCardData->hSCardCtx == 0 || pCardData->hScard == 0) return SCARD_E_INVALID_HANDLE;
    if (!pCardData->pbAtr || pCardData->cbAtr < 2 || pCardData->cbAtr > 0x22)
        return SCARD_E_INVALID_PARAMETER;
    if (!pCardData->pwszCardName) return SCARD_E_INVALID_PARAMETER;
    if (!pCardData->pfnCspAlloc || !pCardData->pfnCspReAlloc || !pCardData->pfnCspFree)
        return SCARD_E_INVALID_PARAMETER;
    if (pCardData->dwVersion < CARD_DATA_VERSION_FOUR)
        return ERROR_REVISION_MISMATCH;

    if (pCardData->dwVersion > CARD_DATA_VERSION_SIX)
        pCardData->dwVersion = CARD_DATA_VERSION_SIX;

    ESTEID_CTX *ctx = (ESTEID_CTX *)pCardData->pfnCspAlloc(sizeof(ESTEID_CTX));
    if (!ctx) return SCARD_E_NO_MEMORY;
    memset(ctx, 0, sizeof(ESTEID_CTX));
    pCardData->pvVendorSpecific = ctx;

    detect_protocol(pCardData->hScard, &ctx->dwProtocol);

    /* Auto-detect EstEID 2025 (Thales: ATR 3B FF / 3B 8F) vs EstEID 2018 (IDEMIA: 3B DB / 3B DC) */
    DWORD rc;
    if (pCardData->pbAtr[1] == 0xFF || pCardData->pbAtr[1] == 0x8F) {
        ctx->bIs2025 = TRUE;
        rc = select_aid_bytes(pCardData, THALES_AID, sizeof(THALES_AID));
        if (rc != SCARD_S_SUCCESS) {
            ctx->bIs2025 = FALSE;
            rc = select_aid_bytes(pCardData, IASECC_AID, sizeof(IASECC_AID));
        }
    } else {
        ctx->bIs2025 = FALSE;
        rc = select_aid_bytes(pCardData, IASECC_AID, sizeof(IASECC_AID));
        if (rc != SCARD_S_SUCCESS) {
            ctx->bIs2025 = TRUE;
            rc = select_aid_bytes(pCardData, THALES_AID, sizeof(THALES_AID));
        }
    }
    if (rc != SCARD_S_SUCCESS) goto fail;

    rc = esteid_read_docnr(pCardData, ctx);
    if (rc != SCARD_S_SUCCESS) goto fail;

    rc = esteid_read_auth_cert(pCardData, ctx);
    if (rc != SCARD_S_SUCCESS) goto fail;

    /* Deterministic 16-byte cardid derived from "EE18"/"EE25" + doc number */
    memset(ctx->cardId, 0, sizeof(ctx->cardId));
    memcpy(ctx->cardId, ctx->bIs2025 ? "EE25" : "EE18", 4);
    DWORD copyLen = (ctx->cbDocNr < 12) ? ctx->cbDocNr : 12;
    memcpy(ctx->cardId + 4, ctx->szDocNr, copyLen);

    /* Container name matching IDEMIA format: "Authentication 01 (<docnr>)" */
    {
        static const WCHAR prefix[] = L"Authentication 01 (";
        DWORD idx = 0;
        for (DWORD i = 0; prefix[i] && idx < MAX_CONTAINER_NAME_LEN; i++)
            ctx->wszContainerName[idx++] = prefix[i];
        for (DWORD i = 0; i < ctx->cbDocNr && idx < MAX_CONTAINER_NAME_LEN - 1; i++)
            ctx->wszContainerName[idx++] = (WCHAR)(unsigned char)ctx->szDocNr[i];
        if (idx < MAX_CONTAINER_NAME_LEN)
            ctx->wszContainerName[idx++] = L')';
        ctx->wszContainerName[idx] = L'\0';
    }

    /* Populate CardMod v4 callbacks */
    pCardData->pfnCardDeleteContext          = md_CardDeleteContext;
    pCardData->pfnCardQueryCapabilities      = md_CardQueryCapabilities;
    pCardData->pfnCardDeleteContainer        = md_CardDeleteContainer;
    pCardData->pfnCardCreateContainer        = md_CardCreateContainer;
    pCardData->pfnCardGetContainerInfo       = md_CardGetContainerInfo;
    pCardData->pfnCardAuthenticatePin        = md_CardAuthenticatePin;
    pCardData->pfnCardGetChallenge           = md_CardGetChallenge;
    pCardData->pfnCardAuthenticateChallenge  = md_CardAuthenticateChallenge;
    pCardData->pfnCardUnblockPin             = md_CardUnblockPin;
    pCardData->pfnCardChangeAuthenticator    = md_CardChangeAuthenticator;
    pCardData->pfnCardDeauthenticate         = md_CardDeauthenticate;
    pCardData->pfnCardCreateDirectory        = md_CardCreateDirectory;
    pCardData->pfnCardDeleteDirectory        = md_CardDeleteDirectory;
    pCardData->pvUnused3                     = NULL;
    pCardData->pvUnused4                     = NULL;
    pCardData->pfnCardCreateFile             = md_CardCreateFile;
    pCardData->pfnCardReadFile               = md_CardReadFile;
    pCardData->pfnCardWriteFile              = md_CardWriteFile;
    pCardData->pfnCardDeleteFile             = md_CardDeleteFile;
    pCardData->pfnCardEnumFiles              = md_CardEnumFiles;
    pCardData->pfnCardGetFileInfo            = md_CardGetFileInfo;
    pCardData->pfnCardQueryFreeSpace         = md_CardQueryFreeSpace;
    pCardData->pfnCardQueryKeySizes          = md_CardQueryKeySizes;
    pCardData->pfnCardSignData               = md_CardSignData;
    pCardData->pfnCardRSADecrypt             = md_CardRSADecrypt;
    pCardData->pfnCardConstructDHAgreement   = md_CardConstructDHAgreement;

    if (pCardData->dwVersion >= CARD_DATA_VERSION_FIVE) {
        pCardData->pfnCardDeriveKey           = md_CardDeriveKey;
        pCardData->pfnCardDestroyDHAgreement  = md_CardDestroyDHAgreement;
    }

    if (pCardData->dwVersion >= CARD_DATA_VERSION_SIX) {
        pCardData->pfnCardGetChallengeEx         = md_CardGetChallengeEx;
        pCardData->pfnCardAuthenticateEx         = md_CardAuthenticateEx;
        pCardData->pfnCardChangeAuthenticatorEx  = md_CardChangeAuthenticatorEx;
        pCardData->pfnCardDeauthenticateEx       = md_CardDeauthenticateEx;
        pCardData->pfnCardGetContainerProperty   = md_CardGetContainerProperty;
        pCardData->pfnCardSetContainerProperty   = md_CardSetContainerProperty;
        pCardData->pfnCardGetProperty            = md_CardGetProperty;
        pCardData->pfnCardSetProperty            = md_CardSetProperty;
    }

    return SCARD_S_SUCCESS;

fail:
    pCardData->pfnCspFree(ctx);
    pCardData->pvVendorSpecific = NULL;
    return rc;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved) {
    (void)lpReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
