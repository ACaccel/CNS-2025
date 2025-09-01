mkdir tmp

openssl x509 -inform der -in rootCA_cert.bin -out tmp/rootCA.crt
openssl req -new -nodes -newkey rsa:2048 -keyout tmp/client.key -out tmp/client.csr \
  -subj "/C=TW/ST=Taiwan/L=Taipei/O=NTU CNS/OU=VIP/CN=Alice0205/emailAddress=cns@csie.ntu.edu.tw"
openssl x509 -req -in tmp/client.csr \
  -CA tmp/rootCA.crt -CAkey rootCA.key -CAcreateserial \
  -out tmp/client.crt -days 365 -sha256

./connect.exp

rm -rf ./tmp