<?php

namespace App\Http\Controllers;

class SecurityController extends Controller
{
    // 1. Command Injection via shell_exec (SEC-INJ-003)
    public function pingUnsafe()
    {
        return shell_exec("ping -c 1 " . $_GET['host']);
    }


    // 2. PHP Object Injection via unserialize (SEC-INJ-006)
    public function loadSessionUnsafe()
    {
        return unserialize($_POST['payload']);
    }


    // 3. Weak MD5 Magic Hash Comparison (SEC-CRYPTO-001)
    public function verifyTokenUnsafe($input, $storedHash)
    {
        return md5($input) == $storedHash;
    }


    // 4. Reflected XSS via raw echo (SEC-XSS-001)
    public function greetUnsafe()
    {
        echo $_GET['msg'];
    }
}
