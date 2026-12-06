<?php
declare(strict_types=1);

const BOOK_SHARE_TTL = 7 * 86400;
const BOOK_SHARE_CONTEXT = 'personal-opds:book-share:v1';

function bookShareKey(): string
{
    return hash_hmac('sha256',BOOK_SHARE_CONTEXT,SHARE_KEY,true);
}

// The link carries the grant. Authenticated encryption keeps library and file
// names out of the URL and lets expired links remain recognizable indefinitely.
function sealBookShare(array $grant): string
{
    $iv=random_bytes(12);
    $data=openssl_encrypt(json_encode($grant,JSON_THROW_ON_ERROR|JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES),'aes-256-gcm',bookShareKey(),
        OPENSSL_RAW_DATA,$iv,$tag,BOOK_SHARE_CONTEXT);
    if ($data===false) throw new RuntimeException('Cannot encrypt a book share.');
    return rtrim(strtr(base64_encode($iv.$tag.$data),'+/','-_'),'=');
}

function bookShareIdentity(array $stat): array
{
    return [$stat['dev'],$stat['ino'],$stat['size'],$stat['mtime'],$stat['ctime']];
}

function issueBookShare(string $dir,string $name): string
{
    $path=managedBook($dir,$name);
    if (folderPrivate($dir)||isset(privacyRules()[bookRuleKey($dir,$name)]))
        reject('Private books cannot be shared.',403);
    $format=bookFormat($name);
    if (!$format['enabled']||$format['reader']===null) reject('Online reading is unavailable for this format.',415);
    $stat=stat($path);
    if (!$stat||$stat['size']<1||$stat['size']>MAX_FILE_SIZE) reject('This file is too large for online reading.',422);
    $library=currentLibrary();
    $token=sealBookShare([
        'library'=>$library['id'],'dir'=>$dir,'book'=>$name,'epoch'=>$library['book_share_epoch']??'',
        'identity'=>bookShareIdentity($stat),'expires'=>time()+BOOK_SHARE_TTL,
    ]);
    return BASE_URL.'preview.php?token='.$token;
}

function readBookShare(string $token): array
{
    $unavailable='This book share is unavailable. Ask the sender for a new link.';
    if (!preg_match('/\A[A-Za-z0-9_-]{39,2048}\z/D',$token)) reject($unavailable,404);
    $packed=base64_decode(strtr($token,'-_','+/'),true);
    if ($packed===false||rtrim(strtr(base64_encode($packed),'+/','-_'),'=')!==$token) reject($unavailable,404);
    $data=openssl_decrypt(substr($packed,28),'aes-256-gcm',bookShareKey(),OPENSSL_RAW_DATA,
        substr($packed,0,12),substr($packed,12,16),BOOK_SHARE_CONTEXT);
    if ($data===false) reject($unavailable,404);
    $grant=json_decode($data,true,8,JSON_THROW_ON_ERROR);
    if ($grant['expires']<=time()) reject('This book share has expired. Ask the sender for a new link.',410);
    $library=libraryInfo($grant['library']);
    if (empty($library['owner_active'])||!empty($library['archived'])) reject($unavailable,404);
    setLibraryScope($library);
    lockBookRead();
    $library=libraryInfo($grant['library']);
    if (empty($library['owner_active'])||!empty($library['archived'])||
        ($library['book_share_epoch']??'')!==$grant['epoch']) reject($unavailable,404);
    try {
        $path=managedBook($grant['dir'],$grant['book']);
    } catch (RequestError $e) {
        if (!in_array($e->getCode(),[403,404],true)) throw $e;
        reject($unavailable,404);
    }
    $stat=stat($path);
    if (!$stat||bookShareIdentity($stat)!==$grant['identity']) reject($unavailable,404);
    if ($grant['expires']<=time()) reject('This book share has expired. Ask the sender for a new link.',410);
    return [$grant,$path,$stat];
}
