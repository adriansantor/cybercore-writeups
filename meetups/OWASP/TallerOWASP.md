# Guía del Taller OWASP

Esta guía está orientada al entendimiento y resolución del entorno educativo **DVWA** (Damn Vulnerable Web Application) que se usó en el meetup del 18 de diciembre de 2026.

---

## 1. Broken Access Control

*(Corresponde a la categoría A01:2025 – Broken Access Control del OWASP Top 10.)*

### 1.1 Brute force

Cuando te encuentras con unos campos de usuario y contraseña en una página que quieres pentestear, el primer instinto puede ser probar uno a uno todos los valores posibles a ver si hay suerte. Sin embargo, rápidamente te darás cuenta de que es un ataque muy ineficiente, ya que estarías comprobando todas las cadenas resultantes de todas las combinaciones posibles de caracteres Unicode, una por cada campo.

Los humanos no somos seres perfectos y solemos usar patrones comunes para nombrar a ciertos usuarios, e incluso para crear contraseñas similares. Si en lugar de un ataque aleatorio empiezas comprobando una lista dada de contraseñas conocidas (como **RockYou**) o de nombres de usuario habituales (`admin`, `administrador`...), tendrás muchas más probabilidades de encontrar una coincidencia.

**Cómo probarlo con Burp Suite:**

1. Intercepta la petición de login y envíala a **Intruder**.
2. Marca como posición los campos que quieras atacar (usuario, contraseña, o ambos).
3. Elige el modo de ataque según el caso:
   - **Sniper**: cuando solo quieres probar una lista de valores sobre un único campo (o sobre varios campos de uno en uno, reutilizando la misma lista).
   - **Cluster bomb**: cuando tienes dos listas independientes (por ejemplo, usuarios y contraseñas conocidas) y quieres probar **todas las combinaciones posibles** entre ambas. Es el modo adecuado para un ataque de fuerza bruta clásico de usuario + contraseña, y el número de peticiones crece como el producto de ambas listas.
   - **Pitchfork**: cuando tienes varias listas que ya están emparejadas entre sí (por ejemplo, pares usuario-contraseña filtrados en una brecha), y quieres probar cada par en su posición correspondiente, no todas las combinaciones.
4. Lanza el ataque y ordena los resultados por longitud, código de estado o tiempo de respuesta para detectar la petición que tuvo éxito.

### 1.2 File Inclusion

Es una vulnerabilidad consistente en hacer que el servidor ejecute o incluya un archivo que no debería. Existen dos variantes:

- **Local File Inclusion (LFI)**: se incluye/ejecuta un archivo que ya se encuentra presente en el servidor (por ejemplo, mediante *path traversal* hacia `/etc/passwd` o logs del propio sistema).
- **Remote File Inclusion (RFI)**: se incluye/ejecuta un archivo alojado fuera del servidor (normalmente mediante una URL externa), algo que solo es posible si la configuración del lenguaje del lado del servidor lo permite.

### 1.3 File Upload

Muy similar a la anterior, pero la diferencia esencial es que es el propio atacante quien sube el archivo de código a ejecutar, normalmente mediante un campo para subir ficheros de algún tipo que no está correctamente protegido (sin validar extensión, tipo MIME real o contenido del archivo).

---

## 2. Injection

*(Corresponde a la categoría A05:2025 – Injection del OWASP Top 10; en ediciones anteriores del Top 10 se la conocía simplemente como "Injection" en el puesto A03.)*

### 2.1 SQLi

Una de las formas más comunes de implementar un servicio web con persistencia de información es usar una base de datos por detrás. En la amplia mayoría de los casos se utiliza alguna variante de SQL, lo que significa que la aplicación web necesita realizar una consulta a esta base de datos para autenticarte. Por lo tanto, si no se ha protegido de forma correcta, puedes jugar con esa consulta para conseguir información a la que no deberías tener acceso.

Normalmente, estas consultas tienen una forma parecida a esta dentro de la base de datos, introduciendo la información de los campos donde se indica:

```sql
SELECT *
WHERE username = '$username' AND password = '$password';
```

La forma más básica de inyectar código empieza introduciendo una comilla simple para cerrar el primer campo (pudiendo incluir un nombre de usuario antes de eso). Después, se introduce el comando que se quiera ejecutar, normalmente precedido del operador lógico `OR`, y terminado con la apertura de un comentario para que el motor ignore el resto de la consulta original. Algunos ejemplos comunes:

```sql
-- Inyección básica con comilla simple
admin' or '1'='1
-- Resultado: la condición es verdadera, se accede como admin

-- Inyección con comentario
admin'--
-- El comentario elimina el resto de la consulta (la comprobación de la contraseña)

-- Inyección en el campo de contraseña
' OR '1'='1' --
```

En algunos casos la página está mejor configurada y no te muestra la información de forma directa cuando se produce la inyección. En estos casos puedes aplicar **blind SQLi**, que consiste en identificar primero cómo distingue la web entre una condición verdadera y una falsa (un cambio en el contenido, en el tiempo de respuesta, etc.). Si el resultado de ambas operaciones es distinguible de alguna forma, la aplicación sigue siendo vulnerable a SQLi, aunque resulte algo más laborioso de explotar. Una herramienta muy común, pero menos fiable que hacerlo a mano, es SQLMap.

---

## 3. Cryptographic Failures

*(Corresponde a la categoría A04:2025 – Cryptographic Failures del OWASP Top 10.)*

### 3.1 Weak session IDs

Una *session ID* es un token generado por un servidor para mantener una sesión activa con un cliente determinado: te autentica como un usuario concreto durante un periodo de tiempo. Si estas IDs se generan de una forma predecible, es completamente posible adivinar la ID y suplantar la identidad del usuario original.

Las formas más comunes de configurar incorrectamente una session ID son:

- **Incremental secuencial**: el ID aumenta un número fijo de pasos cada vez que se genera uno nuevo, por lo que basta con conocer un ID válido para deducir los adyacentes.
- **Timestamp en milisegundos**: se usa el tiempo transcurrido desde el *epoch* Unix (1 de enero de 1970, 00:00:00 UTC) en milisegundos. A primera vista puede parecer aleatorio, pero al generar varios IDs seguidos se observa que los primeros dígitos se mantienen prácticamente iguales. Además, con algo de práctica se puede reconocer a simple vista porque es una cadena de 13 dígitos: en el momento de escribir esto (finales de 2026) ese valor empieza por `179...`, pero conviene recordar que ese prefijo cambia con el tiempo (puedes comprobar el valor actual en cualquier conversor de *Unix timestamp*).

---

## 4. Authentication Failures

*(Corresponde a la categoría A07:2025 – Authentication Failures del OWASP Top 10; en el Top 10 de 2021 esta categoría se llamaba "Identification and Authentication Failures".)*

### 4.1 JWT

Un **JSON Web Token (JWT)** es un estándar (definido en la RFC 7519) para representar información de forma compacta y verificable entre dos partes, muy usado hoy en día como mecanismo de sesión y autenticación en APIs REST, en sustitución de las cookies de sesión tradicionales.

#### Estructura de un JWT

Un JWT está formado por tres partes codificadas en Base64URL y separadas por puntos:

```
header.payload.signature
```

- **Header**: indica el tipo de token y el algoritmo de firma usado, por ejemplo `{"alg":"HS256","typ":"JWT"}`.
- **Payload**: contiene las *claims* (afirmaciones), como `sub` (usuario), `role`, `exp` (expiración), `iat` (fecha de emisión) o cualquier campo personalizado.
- **Signature**: resultado de firmar el header y el payload con una clave (simétrica, como en HS256, o asimétrica, como en RS256), para garantizar que no se han modificado.

A diferencia de una cookie de sesión opaca, el payload de un JWT **no está cifrado, solo codificado**: cualquiera que intercepte el token puede leer su contenido, aunque no pueda modificarlo sin invalidar la firma (si esta se verifica correctamente).

#### Ataques comunes contra JWT

1. **Firma no verificada**: algunas implementaciones aceptan el token sin comprobar realmente la firma. Para detectarlo, se puede eliminar o corromper los últimos caracteres de la firma; si el servidor sigue aceptando la petición, significa que no está validando la firma y se pueden modificar las *claims* libremente.

2. **`alg: none`**: el estándar JWT contempla un algoritmo `none` que indica que el token no está firmado. Si el servidor no rechaza explícitamente este valor, basta con cambiar el `alg` del header a `none` y dejar la firma vacía para que acepte cualquier *claim* que se desee. Conviene probar también variantes de capitalización (`None`, `NONE`, `nOnE`), ya que algunos filtros solo bloquean la cadena en minúsculas.

3. **Secreto débil (HS256)**: cuando el token se firma con un algoritmo simétrico (HS256) y la clave secreta es débil o común (vacía, `secret`, el nombre de la aplicación, etc.), se puede recuperar mediante fuerza bruta o diccionario (por ejemplo, con `hashcat -m 16500` o la herramienta `jwt_tool`). Una vez obtenido el secreto, se puede firmar cualquier token arbitrario.

4. **Confusión de algoritmos (algorithm confusion, RS256 → HS256)**: ocurre cuando el servidor usa un par de claves RSA (una pública y una privada) para firmar con RS256, pero el código de verificación toma el algoritmo del propio header del token sin comprobar que coincide con el esperado. Si un atacante consigue la clave pública (a menudo expuesta en un endpoint JWKS) y firma un token manipulado usando **HS256 con esa clave pública como si fuera un secreto HMAC**, el servidor puede llegar a validarlo como legítimo, ya que trata esa misma clave como secreto simétrico.

5. **Inyección mediante cabeceras `kid`, `jwk` o `jku`**: estos campos del header pueden indicar al servidor qué clave usar para verificar la firma. Si no se restringen correctamente, un atacante puede apuntar a una clave bajo su control (una inyección SQL/path a través de `kid`, o una URL propia a través de `jku`/`jwk`) para que el servidor valide el token con una clave que el propio atacante ha elegido.

**Herramientas útiles**: la extensión *JWT Editor* de Burp Suite, `jwt_tool` (línea de comandos), `jwt.io` para decodificar tokens rápidamente, y `hashcat` para crackear secretos HMAC débiles.

**Mitigaciones principales**: fijar explícitamente el algoritmo esperado en el lado del servidor (sin leerlo del propio token), rechazar siempre `alg: none`, usar secretos largos y aleatorios (256 bits o más) para HMAC, validar todas las *claims* relevantes (`exp`, `iss`, `aud`) y restringir o deshabilitar el procesamiento de `jku`/`jwk` salvo que sea estrictamente necesario.

---

## Bibliografía

- OWASP Foundation. *OWASP Top 10:2025*. <https://owasp.org/Top10/2025/>
- OWASP Developer Guide. *Top 10*. <https://devguide.owasp.org/en/02-foundations/05-top-ten/>
- PortSwigger. *Burp Intruder attack types*. <https://portswigger.net/burp/documentation/desktop/tools/intruder/configure-attack/attack-types>
- PortSwigger. *Getting started with Burp Intruder*. <https://portswigger.net/burp/documentation/desktop/tools/intruder/getting-started>
- PortSwigger Web Security Academy. *Algorithm confusion attacks (JWT)*. <https://portswigger.net/web-security/jwt/algorithm-confusion>
- OWASP Hunting. *JWT Vulnerabilities*. <https://hunting.owasp.org/payloads/jwt-vulnerabilities/>
