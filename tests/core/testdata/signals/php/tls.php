<?php
curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt_array($c, [CURLOPT_SSL_VERIFYPEER => false]);
curl_setopt_array($c, [CURLOPT_SSL_VERIFYHOST => 0]);
curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);
