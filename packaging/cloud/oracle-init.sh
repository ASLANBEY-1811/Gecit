#!/bin/bash
# Geçit — Oracle Cloud'da sunucu oluştururken "Initialization script" alanına yapıştırın.
# Sunucu açılınca Geçit kendini kurar: hesaplar açık, ücretsiz alan adı ve gerçek sertifika.
curl -fsSL https://raw.githubusercontent.com/ASLANBEY-1811/Gecit/main/install.sh | sh -s -- --accounts --auto-cert > /var/log/gecit-install.log 2>&1
