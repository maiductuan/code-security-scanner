<?php

namespace App\Http\Controllers;

class SecurityControllerSafe extends Controller
{
    // 1. Safe Escaped Shell Argument
    public function pingSafe()
    {
        return shell_exec('ping -c 1 ' . escapeshellarg($_GET['host']));
    }


    // 2. Safe JSON Decoding instead of unserialize
    public function loadSessionSafe()
    {
        return json_decode($_POST['payload'], true);
    }


    // 3. Constant-time Password Verification
    public function verifyTokenSafe($input, $storedHash)
    {
        return password_verify($input, $storedHash);
    }


    // 4. Properly HTML-escaped Output
    public function greetSafe()
    {
        echo htmlspecialchars($_GET['msg'], ENT_QUOTES, 'UTF-8');
    }
}
