for store in Root CA; do
  echo "=== Machine store: $store ==="
  certutil.exe -store "$store" 2>&1 | grep -i -E 'Subject:|Issuer:|prisma|proxy|singlife'

  echo "=== Current-user store: $store ==="
  certutil.exe -user -store "$store" 2>&1 | grep -i -E 'Subject:|Issuer:|prisma|proxy|singlife'
done
