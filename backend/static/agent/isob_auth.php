<?php
// ИСОБ: отправка событий входа в Битрикс (успешных и неудачных). Пароль не передаётся.
// Установка: положить в <корень сайта>/local/php_interface/, вписать токен интеграции
// «Сервис аутентификации» вместо __ISOB_AUTH_TOKEN__, подключить из init.php.
if (!defined('ISOB_INGEST_URL')) {
    define('ISOB_INGEST_URL', 'https://siem.vis.center/ingest/events/');
    define('ISOB_AUTH_TOKEN', '__ISOB_AUTH_TOKEN__');
}

if (!function_exists('isobOnAfterUserLogin')) {
    function isobOnAfterUserLogin(&$fields)
    {
        $ok = !empty($fields['USER_ID']) && (int)$fields['USER_ID'] > 0;
        isobSend([
            '@timestamp' => gmdate('c'),
            'event' => [
                'kind' => 'event', 'category' => 'authentication', 'action' => 'login',
                'outcome' => $ok ? 'success' : 'failure', 'dataset' => 'bitrix.auth',
            ],
            'source'     => ['ip' => $_SERVER['REMOTE_ADDR'] ?? ''],
            'user'       => ['name' => (string)($fields['LOGIN'] ?? ''),
                             'id'   => $ok ? (string)$fields['USER_ID'] : ''],
            'user_agent' => ['original' => (string)($_SERVER['HTTP_USER_AGENT'] ?? '')],
            'url'        => ['domain' => (string)($_SERVER['HTTP_HOST'] ?? ''),
                             'path'   => (string)parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH)],
            'message'    => $ok ? '' : strip_tags((string)($fields['RESULT_MESSAGE']['MESSAGE'] ?? '')),
        ]);
    }

    function isobSend(array $event)
    {
        if (!function_exists('curl_init')) {
            return;
        }
        $ch = curl_init(ISOB_INGEST_URL);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => json_encode($event, JSON_UNESCAPED_UNICODE),
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json',
                                       'Authorization: Bearer ' . ISOB_AUTH_TOKEN],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 1,
            CURLOPT_TIMEOUT        => 2,   // ИСОБ недоступна - вход не тормозит дольше 2 с
        ]);
        @curl_exec($ch);
        curl_close($ch);
    }

    \Bitrix\Main\EventManager::getInstance()->addEventHandler(
        'main', 'OnAfterUserLogin', 'isobOnAfterUserLogin'
    );
}
