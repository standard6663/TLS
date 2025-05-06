## cert

### fake_cert
* param
  - `SNI` (string): 要访问的目标 SNI（服务器名称指示符）。该值指定了请求的目标服务器。
* return
  - `output_cert_der_path` (string): 伪造后的证书路径，保存伪造证书的文件路径。
* description
  - 该函数用于伪造指定目标服务器的证书，并将其保存至本地（网关）。提供的 `SNI` 参数用于指定要访问的服务器名称，函数会基于该名称生成伪造证书并返回证书保存的路径。
