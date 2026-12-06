<?php

include 'source/low.php';

// Cross-File PHP File Inclusion (SEC-FILE-001 / SEC-TAINT-PATH)
include $file;
