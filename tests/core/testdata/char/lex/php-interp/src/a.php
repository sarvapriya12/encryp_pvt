<?php
function f($x) {
    $s = "$x {${md5($x)}}";
    return $s;
}
?>
