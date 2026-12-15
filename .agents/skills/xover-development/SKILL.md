---
name: xover-development
description: Integrar XOver en un proyecto web y desarrollar o depurar sus vistas XML/XSLT y componentes XHTML. Usar al configurar el manifest, conectar datos y vistas, trabajar con scope, eventos y reactividad o verificar los directorios virtuales de XOver y Widgets en IIS.
---

# Desarrollo con XOver

Para una integración nueva, usa el [ejemplo mínimo](references/getting-started.md) para conectar una fuente XML y una vista XSLT. Comprueba ese recorrido antes de introducir componentes o datos remotos.

En un proyecto existente, identifica la versión del framework y sigue la ruta concreta: interacción, nodo o atributo en scope, evento, consumidor y render. Lee el componente comparable y busca los símbolos relevantes en `xo.js`. Antes de editar un widget, verifica qué recurso resuelve el manifest; puede haber copias locales y recursos compartidos con el mismo nombre.

## Desarrollo con directorios virtuales de IIS

En desarrollo, usa los repositorios de trabajo compartidos para `/xover` y `/widgets`. Así cada cambio se prueba directamente en los sitios vinculados. Los submódulos fijan las versiones del proyecto para distribución. Evita copiar cambios entre repositorios, actualizar los submódulos o cambiar ramas para hacer una prueba local.

1. Identifica el sitio y la aplicación que atienden la URL. Consulta `& "$env:windir\System32\inetsrv\appcmd.exe" list vdir "/app.name:$sitio/"` en PowerShell para la raíz. Para una aplicación anidada, usa su nombre completo en IIS. Comprueba la ruta física de cada alias, incluso si existe una carpeta homónima en el portal.
2. Resuelve la URL efectiva desde el manifest, el HTML o los imports de XSLT. Un directorio virtual puede ocultar el submódulo en disco. Comprueba con `git -C <ruta> status -sb` y `git -C <ruta> rev-parse HEAD` qué copia editar. Revisa qué otros sitios la comparten y conserva su comportamiento predeterminado.
3. Descarga por HTTPS el recurso con su ruta y versión reales, por ejemplo `xo.js` o `widgets/shell/shell.xslt`. Compara el SHA-256 de la respuesta con el archivo físico. Si el servidor transforma el contenido, contrasta el fragmento relevante. Para probar XSLT, resuelve también las inclusiones desde las rutas servidas. Verifica el resultado en el navegador cuando sea posible.
4. Si falta un alias y el encargo incluye configurar IIS, enlázalo al repositorio de desarrollo identificado. Conserva las rutas de producción. Si hay diferencias pendientes en el submódulo, revísalas antes de trasladar un cambio puntual al repositorio activo.

## Peticiones y renderizado

Para cargar y renderizar datos de una vista XOver, declara la fuente, la XSLT y su destino en el manifest o en los atributos de XOver que ya usa el proyecto. Si necesitas iniciar una petición desde JavaScript, usa la API de XOver. Evita crear una ruta paralela con `window.fetch`, `DOMParser`, `XSLTProcessor` o inserción manual del HTML del reporte. Así la petición y el render conservan su contexto, eventos y reactividad.

- Para componer widgets o generar componentes desde XSLT, consulta [componentes y vistas](references/components.md).
- Para depurar contexto, peticiones, eventos o render, consulta [scope y reactividad](references/runtime.md).

Conserva la relación entre los datos XML, la vista XSLT y el host XHTML. Valida la salida de la transformación y, cuando haya componentes, la instancia compuesta con su scope real. Distingue una comprobación estática de una prueba ejecutada en el navegador.
