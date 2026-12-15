/*
 * cardmod_min.h - Clean-room minimal Windows Smart Card Minidriver (CardMod v6)
 * ABI definitions based on Microsoft's published Smart Card Minidriver Specification.
 */

#ifndef CARDMOD_MIN_H
#define CARDMOD_MIN_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <wincrypt.h>
#include <winscard.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CARD_DATA_VERSION_FOUR      4
#define CARD_DATA_VERSION_FIVE      5
#define CARD_DATA_VERSION_SIX       6
#define CARD_DATA_CURRENT_VERSION   CARD_DATA_VERSION_SIX

#define AT_KEYEXCHANGE              1
#define AT_SIGNATURE                2
#define AT_ECDSA_P256               3
#define AT_ECDSA_P384               4
#define AT_ECDSA_P521               5
#define AT_ECDHE_P256               6
#define AT_ECDHE_P384               7
#define AT_ECDHE_P521               8

#define MAX_CONTAINER_NAME_LEN      39
#define CONTAINER_MAP_VALID_CONTAINER   1
#define CONTAINER_MAP_DEFAULT_CONTAINER 2

#define wszCARD_USER_USER           L"user"
#define wszCARD_USER_ADMIN          L"admin"

#define CARD_CACHE_FILE_CURRENT_VERSION        1
#define CARD_CAPABILITIES_CURRENT_VERSION      1
#define CONTAINER_INFO_CURRENT_VERSION         0
#define CARD_FILE_INFO_CURRENT_VERSION         1
#define CARD_FREE_SPACE_INFO_CURRENT_VERSION   1
#define CARD_KEY_SIZES_CURRENT_VERSION         1
#define CARD_SIGNING_INFO_BASIC_VERSION        1
#define CARD_SIGNING_INFO_CURRENT_VERSION      2
#define PIN_CACHE_POLICY_CURRENT_VERSION       6
#define PIN_INFO_CURRENT_VERSION               6

#define CARD_PADDING_INFO_PRESENT   0x40000000
#define CARD_BUFFER_SIZE_ONLY       0x20000000
#define CARD_PADDING_NONE           0x00000001
#define CARD_PADDING_PKCS1          0x00000002
#define CARD_PADDING_PSS            0x00000004

#define ROLE_EVERYONE               0
#define ROLE_USER                   1
#define ROLE_ADMIN                  2
#define CREATE_PIN_SET(PinId)       (1U << (PinId))

#define CP_CACHE_MODE_GLOBAL_CACHE  1
#define CP_CACHE_MODE_SESSION_ONLY  2
#define CP_CACHE_MODE_NO_CACHE      3

#define CARD_AUTHENTICATE_GENERATE_SESSION_PIN  0x10000000
#define CARD_AUTHENTICATE_SESSION_PIN           0x20000000
#define CARD_PIN_SILENT_CONTEXT                 0x00000040
#define CARD_PIN_STRENGTH_PLAINTEXT             0x1

/* Card Properties (CardGetProperty / CardSetProperty) */
#define CP_CARD_FREE_SPACE                  L"Free Space"
#define CP_CARD_CAPABILITIES                L"Capabilities"
#define CP_CARD_KEYSIZES                    L"Key Sizes"
#define CP_CARD_READ_ONLY                   L"Read Only Mode"
#define CP_CARD_CACHE_MODE                  L"Cache Mode"
#define CP_SUPPORTS_WIN_X509_ENROLLMENT     L"Supports Windows x.509 Enrollment"
#define CP_CARD_GUID                        L"Card Identifier"
#define CP_CARD_SERIAL_NO                   L"Card Serial Number"
#define CP_CARD_PIN_INFO                    L"PIN Information"
#define CP_CARD_LIST_PINS                   L"PIN List"
#define CP_CARD_AUTHENTICATED_STATE         L"Authenticated State"
#define CP_CARD_PIN_STRENGTH_VERIFY         L"PIN Strength Verify"
#define CP_KEY_IMPORT_SUPPORT               L"Key Import Support"
#define CP_PARENT_WINDOW                    L"Parent Window"
#define CP_PIN_CONTEXT_STRING               L"PIN Context String"

/* Container Properties (CardGetContainerProperty / CardSetContainerProperty) */
#define CCP_CONTAINER_INFO                  L"Container Info"
#define CCP_PIN_IDENTIFIER                  L"PIN Identifier"

typedef DWORD PIN_ID, *PPIN_ID;
typedef DWORD PIN_SET, *PPIN_SET;

typedef enum _CARD_DIRECTORY_ACCESS_CONDITION {
    InvalidDirAc = 0,
    UserCreateDeleteDirAc = 1,
    AdminCreateDeleteDirAc = 2
} CARD_DIRECTORY_ACCESS_CONDITION;

typedef enum _CARD_FILE_ACCESS_CONDITION {
    InvalidAc = 0,
    EveryoneReadUserWriteAc = 1,
    UserWriteExecuteAc = 2,
    EveryoneReadAdminWriteAc = 3,
    UnknownAc = 4
} CARD_FILE_ACCESS_CONDITION;

typedef enum _SECRET_TYPE {
    AlphaNumericPinType = 0,
    ExternalPinType,
    ChallengeResponsePinType,
    EmptyPinType
} SECRET_TYPE;

typedef enum _SECRET_PURPOSE {
    AuthenticationPin = 0,
    DigitalSignaturePin,
    EncryptionPin,
    NonRepudiationPin,
    AdministratorPin,
    PrimaryCardPin
} SECRET_PURPOSE;

typedef enum _PIN_CACHE_POLICY_TYPE {
    PinCacheNormal = 0,
    PinCacheTimed,
    PinCacheNone
} PIN_CACHE_POLICY_TYPE;

typedef struct _CARD_CACHE_FILE_FORMAT {
    BYTE bVersion;
    BYTE bPinsFreshness;
    WORD wContainersFreshness;
    WORD wFilesFreshness;
} CARD_CACHE_FILE_FORMAT, *PCARD_CACHE_FILE_FORMAT;

typedef struct _CONTAINER_MAP_RECORD {
    WCHAR wszGuid[MAX_CONTAINER_NAME_LEN + 1];
    BYTE  bFlags;
    BYTE  bReserved;
    WORD  wSigKeySizeBits;
    WORD  wKeyExchangeKeySizeBits;
} CONTAINER_MAP_RECORD, *PCONTAINER_MAP_RECORD;

typedef struct _CARD_CAPABILITIES {
    DWORD dwVersion;
    BOOL  fCertificateCompression;
    BOOL  fKeyGen;
} CARD_CAPABILITIES, *PCARD_CAPABILITIES;

typedef struct _CONTAINER_INFO {
    DWORD dwVersion;
    DWORD dwReserved;
    DWORD cbSigPublicKey;
    PBYTE pbSigPublicKey;
    DWORD cbKeyExPublicKey;
    PBYTE pbKeyExPublicKey;
} CONTAINER_INFO, *PCONTAINER_INFO;

typedef struct _CARD_FILE_INFO {
    DWORD                      dwVersion;
    DWORD                      cbFileSize;
    CARD_FILE_ACCESS_CONDITION AccessCondition;
} CARD_FILE_INFO, *PCARD_FILE_INFO;

typedef struct _CARD_FREE_SPACE_INFO {
    DWORD dwVersion;
    DWORD dwBytesAvailable;
    DWORD dwKeyContainersAvailable;
    DWORD dwMaxKeyContainers;
} CARD_FREE_SPACE_INFO, *PCARD_FREE_SPACE_INFO;

typedef struct _CARD_KEY_SIZES {
    DWORD dwVersion;
    DWORD dwMinimumBitlen;
    DWORD dwDefaultBitlen;
    DWORD dwMaximumBitlen;
    DWORD dwIncrementalBitlen;
} CARD_KEY_SIZES, *PCARD_KEY_SIZES;

typedef struct _CARD_RSA_DECRYPT_INFO {
    DWORD dwVersion;
    BYTE  bContainerIndex;
    DWORD dwKeySpec;
    PBYTE pbData;
    DWORD cbData;
} CARD_RSA_DECRYPT_INFO, *PCARD_RSA_DECRYPT_INFO;

typedef struct _CARD_SIGNING_INFO {
    DWORD  dwVersion;
    BYTE   bContainerIndex;
    DWORD  dwKeySpec;
    DWORD  dwSigningFlags;
    ALG_ID aiHashAlg;
    PBYTE  pbData;
    DWORD  cbData;
    PBYTE  pbSignedData;
    DWORD  cbSignedData;
    LPVOID pPaddingInfo;
    DWORD  dwPaddingType;
} CARD_SIGNING_INFO, *PCARD_SIGNING_INFO;

typedef struct _CARD_DH_AGREEMENT_INFO {
    DWORD dwVersion;
    BYTE  bContainerIndex;
    DWORD dwFlags;
    DWORD dwPublicKey;
    PBYTE pbPublicKey;
    PBYTE pbReserved;
    DWORD cbReserved;
    BYTE  bSecretAgreementIndex;
} CARD_DH_AGREEMENT_INFO, *PCARD_DH_AGREEMENT_INFO;

typedef struct _CARD_DERIVE_KEY {
    DWORD   dwVersion;
    DWORD   dwFlags;
    LPCWSTR pwszKDF;
    BYTE    bSecretAgreementIndex;
    PVOID   pParameterList;
    PBYTE   pbDerivedKey;
    DWORD   cbDerivedKey;
} CARD_DERIVE_KEY, *PCARD_DERIVE_KEY;

typedef struct _PIN_CACHE_POLICY {
    DWORD                 dwVersion;
    PIN_CACHE_POLICY_TYPE PinCachePolicyType;
    DWORD                 dwPinCachePolicyInfo;
} PIN_CACHE_POLICY, *PPIN_CACHE_POLICY;

typedef struct _PIN_INFO {
    DWORD            dwVersion;
    SECRET_TYPE      PinType;
    SECRET_PURPOSE   PinPurpose;
    PIN_SET          dwChangePermission;
    PIN_SET          dwUnblockPermission;
    PIN_CACHE_POLICY PinCachePolicy;
    DWORD            dwFlags;
} PIN_INFO, *PPIN_INFO;

typedef struct _CARD_DATA CARD_DATA, *PCARD_DATA;

/* CSP callbacks */
typedef LPVOID (WINAPI *PFN_CSP_ALLOC)(SIZE_T Size);
typedef LPVOID (WINAPI *PFN_CSP_REALLOC)(LPVOID Address, SIZE_T Size);
typedef VOID   (WINAPI *PFN_CSP_FREE)(LPVOID Address);
typedef DWORD  (WINAPI *PFN_CSP_CACHE_ADD_FILE)(PVOID pvCacheContext, LPWSTR wszTag, DWORD dwFlags, PBYTE pbData, DWORD cbData);
typedef DWORD  (WINAPI *PFN_CSP_CACHE_LOOKUP_FILE)(PVOID pvCacheContext, LPWSTR wszTag, DWORD dwFlags, PBYTE *ppbData, PDWORD pcbData);
typedef DWORD  (WINAPI *PFN_CSP_CACHE_DELETE_FILE)(PVOID pvCacheContext, LPWSTR wszTag, DWORD dwFlags);
typedef DWORD  (WINAPI *PFN_CSP_PAD_DATA)(PCARD_SIGNING_INFO pSigningInfo, DWORD cbMaxWidth, DWORD *pcbPaddedBuffer, PBYTE *ppbPaddedBuffer);
typedef DWORD  (WINAPI *PFN_CSP_GET_DH_AGREEMENT)(PCARD_DATA pCardData, PVOID hSecretAgreement, BYTE *pbSecretAgreementIndex, DWORD dwFlags);

/* Minidriver v4 callbacks */
typedef DWORD (WINAPI *PFN_CARD_DELETE_CONTEXT)(PCARD_DATA pCardData);
typedef DWORD (WINAPI *PFN_CARD_QUERY_CAPABILITIES)(PCARD_DATA pCardData, PCARD_CAPABILITIES pCardCapabilities);
typedef DWORD (WINAPI *PFN_CARD_DELETE_CONTAINER)(PCARD_DATA pCardData, BYTE bContainerIndex, DWORD dwReserved);
typedef DWORD (WINAPI *PFN_CARD_CREATE_CONTAINER)(PCARD_DATA pCardData, BYTE bContainerIndex, DWORD dwFlags, DWORD dwKeySpec, DWORD dwKeySize, PBYTE pbKeyData);
typedef DWORD (WINAPI *PFN_CARD_GET_CONTAINER_INFO)(PCARD_DATA pCardData, BYTE bContainerIndex, DWORD dwFlags, PCONTAINER_INFO pContainerInfo);
typedef DWORD (WINAPI *PFN_CARD_AUTHENTICATE_PIN)(PCARD_DATA pCardData, LPWSTR pwszUserId, PBYTE pbPin, DWORD cbPin, PDWORD pcAttemptsRemaining);
typedef DWORD (WINAPI *PFN_CARD_GET_CHALLENGE)(PCARD_DATA pCardData, PBYTE *ppbChallengeData, PDWORD pcbChallengeData);
typedef DWORD (WINAPI *PFN_CARD_AUTHENTICATE_CHALLENGE)(PCARD_DATA pCardData, PBYTE pbResponseData, DWORD cbResponseData, PDWORD pcAttemptsRemaining);
typedef DWORD (WINAPI *PFN_CARD_UNBLOCK_PIN)(PCARD_DATA pCardData, LPWSTR pwszUserId, PBYTE pbAuthenticationData, DWORD cbAuthenticationData, PBYTE pbNewPinData, DWORD cbNewPinData, DWORD cRetryCount, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_CHANGE_AUTHENTICATOR)(PCARD_DATA pCardData, LPWSTR pwszUserId, PBYTE pbCurrentAuthenticator, DWORD cbCurrentAuthenticator, PBYTE pbNewAuthenticator, DWORD cbNewAuthenticator, DWORD cRetryCount, DWORD dwFlags, PDWORD pcAttemptsRemaining);
typedef DWORD (WINAPI *PFN_CARD_DEAUTHENTICATE)(PCARD_DATA pCardData, LPWSTR pwszUserId, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_CREATE_DIRECTORY)(PCARD_DATA pCardData, LPSTR pszDirectoryName, CARD_DIRECTORY_ACCESS_CONDITION AccessCondition);
typedef DWORD (WINAPI *PFN_CARD_DELETE_DIRECTORY)(PCARD_DATA pCardData, LPSTR pszDirectoryName);
typedef DWORD (WINAPI *PFN_CARD_CREATE_FILE)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR pszFileName, DWORD cbInitialCreationSize, CARD_FILE_ACCESS_CONDITION AccessCondition);
typedef DWORD (WINAPI *PFN_CARD_READ_FILE)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR pszFileName, DWORD dwFlags, PBYTE *ppbData, PDWORD pcbData);
typedef DWORD (WINAPI *PFN_CARD_WRITE_FILE)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR pszFileName, DWORD dwFlags, PBYTE pbData, DWORD cbData);
typedef DWORD (WINAPI *PFN_CARD_DELETE_FILE)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR pszFileName, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_ENUM_FILES)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR *pmszFileNames, LPDWORD pdwcbFileName, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_GET_FILE_INFO)(PCARD_DATA pCardData, LPSTR pszDirectoryName, LPSTR pszFileName, PCARD_FILE_INFO pCardFileInfo);
typedef DWORD (WINAPI *PFN_CARD_QUERY_FREE_SPACE)(PCARD_DATA pCardData, DWORD dwFlags, PCARD_FREE_SPACE_INFO pCardFreeSpaceInfo);
typedef DWORD (WINAPI *PFN_CARD_QUERY_KEY_SIZES)(PCARD_DATA pCardData, DWORD dwKeySpec, DWORD dwFlags, PCARD_KEY_SIZES pKeySizes);
typedef DWORD (WINAPI *PFN_CARD_SIGN_DATA)(PCARD_DATA pCardData, PCARD_SIGNING_INFO pInfo);
typedef DWORD (WINAPI *PFN_CARD_RSA_DECRYPT)(PCARD_DATA pCardData, PCARD_RSA_DECRYPT_INFO pInfo);
typedef DWORD (WINAPI *PFN_CARD_CONSTRUCT_DH_AGREEMENT)(PCARD_DATA pCardData, PCARD_DH_AGREEMENT_INFO pAgreementInfo);

/* Minidriver v5 callbacks */
typedef DWORD (WINAPI *PFN_CARD_DERIVE_KEY)(PCARD_DATA pCardData, PCARD_DERIVE_KEY pAgreementInfo);
typedef DWORD (WINAPI *PFN_CARD_DESTROY_DH_AGREEMENT)(PCARD_DATA pCardData, BYTE bSecretAgreementIndex, DWORD dwFlags);

/* Minidriver v6 callbacks */
typedef DWORD (WINAPI *PFN_CARD_GET_CHALLENGE_EX)(PCARD_DATA pCardData, PIN_ID PinId, PBYTE *ppbChallengeData, PDWORD pcbChallengeData, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_AUTHENTICATE_EX)(PCARD_DATA pCardData, PIN_ID PinId, DWORD dwFlags, PBYTE pbPinData, DWORD cbPinData, PBYTE *ppbSessionPin, PDWORD pcbSessionPin, PDWORD pcAttemptsRemaining);
typedef DWORD (WINAPI *PFN_CARD_CHANGE_AUTHENTICATOR_EX)(PCARD_DATA pCardData, DWORD dwFlags, PIN_ID dwAuthenticatingPinId, PBYTE pbAuthenticatingPinData, DWORD cbAuthenticatingPinData, PIN_ID dwTargetPinId, PBYTE pbTargetData, DWORD cbTargetData, DWORD cRetryCount, PDWORD pcAttemptsRemaining);
typedef DWORD (WINAPI *PFN_CARD_DEAUTHENTICATE_EX)(PCARD_DATA pCardData, PIN_SET PinId, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_GET_CONTAINER_PROPERTY)(PCARD_DATA pCardData, BYTE bContainerIndex, LPCWSTR wszProperty, PBYTE pbData, DWORD cbData, PDWORD pdwDataLen, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_SET_CONTAINER_PROPERTY)(PCARD_DATA pCardData, BYTE bContainerIndex, LPCWSTR wszProperty, PBYTE pbData, DWORD cbDataLen, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_GET_PROPERTY)(PCARD_DATA pCardData, LPCWSTR wszProperty, PBYTE pbData, DWORD cbData, PDWORD pdwDataLen, DWORD dwFlags);
typedef DWORD (WINAPI *PFN_CARD_SET_PROPERTY)(PCARD_DATA pCardData, LPCWSTR wszProperty, PBYTE pbData, DWORD cbDataLen, DWORD dwFlags);

struct _CARD_DATA {
    DWORD                           dwVersion;
    PBYTE                           pbAtr;
    DWORD                           cbAtr;
    LPWSTR                          pwszCardName;
    PFN_CSP_ALLOC                   pfnCspAlloc;
    PFN_CSP_REALLOC                 pfnCspReAlloc;
    PFN_CSP_FREE                    pfnCspFree;
    PFN_CSP_CACHE_ADD_FILE          pfnCspCacheAddFile;
    PFN_CSP_CACHE_LOOKUP_FILE       pfnCspCacheLookupFile;
    PFN_CSP_CACHE_DELETE_FILE       pfnCspCacheDeleteFile;
    PVOID                           pvCacheContext;
    PFN_CSP_PAD_DATA                pfnCspPadData;
    SCARDCONTEXT                    hSCardCtx;
    SCARDHANDLE                     hScard;
    PVOID                           pvVendorSpecific;

    /* Version 4 */
    PFN_CARD_DELETE_CONTEXT         pfnCardDeleteContext;
    PFN_CARD_QUERY_CAPABILITIES     pfnCardQueryCapabilities;
    PFN_CARD_DELETE_CONTAINER       pfnCardDeleteContainer;
    PFN_CARD_CREATE_CONTAINER       pfnCardCreateContainer;
    PFN_CARD_GET_CONTAINER_INFO     pfnCardGetContainerInfo;
    PFN_CARD_AUTHENTICATE_PIN       pfnCardAuthenticatePin;
    PFN_CARD_GET_CHALLENGE          pfnCardGetChallenge;
    PFN_CARD_AUTHENTICATE_CHALLENGE pfnCardAuthenticateChallenge;
    PFN_CARD_UNBLOCK_PIN            pfnCardUnblockPin;
    PFN_CARD_CHANGE_AUTHENTICATOR   pfnCardChangeAuthenticator;
    PFN_CARD_DEAUTHENTICATE         pfnCardDeauthenticate;
    PFN_CARD_CREATE_DIRECTORY       pfnCardCreateDirectory;
    PFN_CARD_DELETE_DIRECTORY       pfnCardDeleteDirectory;
    LPVOID                          pvUnused3;
    LPVOID                          pvUnused4;
    PFN_CARD_CREATE_FILE            pfnCardCreateFile;
    PFN_CARD_READ_FILE              pfnCardReadFile;
    PFN_CARD_WRITE_FILE             pfnCardWriteFile;
    PFN_CARD_DELETE_FILE            pfnCardDeleteFile;
    PFN_CARD_ENUM_FILES             pfnCardEnumFiles;
    PFN_CARD_GET_FILE_INFO          pfnCardGetFileInfo;
    PFN_CARD_QUERY_FREE_SPACE       pfnCardQueryFreeSpace;
    PFN_CARD_QUERY_KEY_SIZES        pfnCardQueryKeySizes;
    PFN_CARD_SIGN_DATA              pfnCardSignData;
    PFN_CARD_RSA_DECRYPT            pfnCardRSADecrypt;
    PFN_CARD_CONSTRUCT_DH_AGREEMENT pfnCardConstructDHAgreement;

    /* Version 5 */
    PFN_CARD_DERIVE_KEY             pfnCardDeriveKey;
    PFN_CARD_DESTROY_DH_AGREEMENT   pfnCardDestroyDHAgreement;
    PFN_CSP_GET_DH_AGREEMENT        pfnCspGetDHAgreement;

    /* Version 6 */
    PFN_CARD_GET_CHALLENGE_EX       pfnCardGetChallengeEx;
    PFN_CARD_AUTHENTICATE_EX        pfnCardAuthenticateEx;
    PFN_CARD_CHANGE_AUTHENTICATOR_EX pfnCardChangeAuthenticatorEx;
    PFN_CARD_DEAUTHENTICATE_EX      pfnCardDeauthenticateEx;
    PFN_CARD_GET_CONTAINER_PROPERTY pfnCardGetContainerProperty;
    PFN_CARD_SET_CONTAINER_PROPERTY pfnCardSetContainerProperty;
    PFN_CARD_GET_PROPERTY           pfnCardGetProperty;
    PFN_CARD_SET_PROPERTY           pfnCardSetProperty;
};

DWORD WINAPI CardAcquireContext(PCARD_DATA pCardData, DWORD dwFlags);

#ifdef __cplusplus
}
#endif

#endif /* CARDMOD_MIN_H */
