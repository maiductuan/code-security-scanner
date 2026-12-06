<?php

$page = $_GET['page'] ?? 'home';

// Strict Allowlist Mapping to Static Views
switch ($page) {
    case 'about':
        include 'views/about.php';
        break;
    default:
        include 'views/home.php';
        break;
}
