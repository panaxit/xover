# Vistas del store activo y contenido proyectado

## Cambiar de vista

Cuando cambia el store activo, XOver renderiza su vista y las secciones
vinculadas con `xo-source="active"` o `xo-store="active"`. Una sección
vinculada a un store fijo conserva su propia fuente. Por ejemplo, un
encabezado puede seguir la ruta mientras un panel lateral sigue mostrando
el mismo catálogo.

Si dos vistas comparten un destino como `#view`, XOver identifica los
elementos que montó cada store. Al navegar sustituye la vista anterior
y conserva los demás hijos del destino. Antes de aplicar un resultado
asíncrono de la vista activa, comprueba que el store siga activo. Al
combinar el DOM también comprueba si empezó otra actualización del mismo
destino mientras esperaba.

## Actualizar el slot por defecto

En un componente con un `<slot/>` sin atributos, XOver conserva la
declaración del contenido recibido y las referencias a los nodos que
proyectó. Al volver a renderizar una invocación del mismo componente,
`xover.xml.getDifferences` compara esa declaración con el contenido
entrante. Esto permite distinguir un cambio de la vista de un atributo
que agregó el propio control durante la interacción.

Con `<template><slot/></template>`, si cambia únicamente un atributo
como `title` de un botón proyectado, XOver puede añadirlo, actualizarlo
o quitarlo en el mismo botón. También actualiza la declaración que
usará como referencia en el próximo render.

Los cambios de estructura, texto, atributos con namespace o atributos
como `id`, `class`, `style` y `xo-*` siguen la comparación general.
Las secciones, los componentes anidados y los nodos `xo-static`
también conservan sus propias reglas de actualización.

## Aplicar una fuente envuelta en `<body>`

Una fuente que devuelve un nodo `Text` se guarda en `xover.sources`
dentro de un `<body>`, porque el texto suelto no puede ser hijo directo
del documento. Al combinar un `<body>` HTML con un elemento o fragmento,
`xover.xml.combine` usa los hijos del `<body>` como contenido del destino.
El destino conserva su identidad y sus atributos aunque cambie el
`scope`. Si el `<body>` está vacío, se vacía el destino.

Por ejemplo, si `CurrentYear` devuelve `2026`, el texto actualiza el
contenido de `<label xo-source="CurrentYear">` dentro del pie de página.
La prueba `tests/body-content.cjs` cubre un cambio de scope, contenido
mixto y una respuesta vacía.

## Cargar el detalle desde un comentario del modelo

Un comentario dentro de un elemento puede reservar el lugar donde una
acción de la vista cargará más XML. Por ejemplo, un día del resumen
mensual puede incluir esta referencia.

```xml
<dia fecha="20261101" total="1200">
  <!-- ?@fecha=20261101&^X-Page-Index=1 -->
</dia>
```

La vista pasa el nodo comentario del modelo a
`xo.loadContinuation(comentario)` al abrir ese día. La petición conserva
la fuente y los filtros de la consulta. Los parámetros indicados en el
comentario sustituyen los homónimos. `@` forma parte del nombre del
parámetro SQL y `^` indica un encabezado HTTP. Dentro de un comentario
XML se escribe el separador `&` literalmente.

Con `#ventas-detalle?fecha=20261101`, la petición usa la fuente del
store indicado en el manifiesto. Una URL HTTP o HTTPS externa utiliza
sus parámetros y las reglas de manifiesto específicas de su origen.
Ambas formas conservan la navegación actual.

Si el detalle devuelve otro comentario relativo, XOver toma como base
la URL de la petición que trajo ese bloque. Por ejemplo, si
`#ventas-detalle?fecha=20261101` devuelve `<!-- ?pagina=2 -->`, la
siguiente petición consulta la página 2 de esa misma fuente y conserva
la fecha. El resumen mensual sigue siendo el documento que contiene las filas.

`continuationOrigins` asocia los nodos insertados con esa URL en un
`WeakMap`. Al resolver un comentario que empieza con `?`, XOver busca
la asociación desde el propio comentario hacia sus ancestros. Si no la
encuentra, usa `marker.ownerDocument.url`. Al insertar un fragmento registra
cada hijo y, con `merge: true`, registra las copias que se incorporan al
modelo. Así cada bloque conserva su propia base sin añadir atributos al XML.

Por defecto se inserta la raíz del XML recibido en el lugar del
comentario. El segundo argumento puede seleccionar un elemento o
devolver un `DocumentFragment` con las filas elegidas. Si la respuesta
enriquece un registro existente, se puede incorporar su contenido al
padre del comentario.

```js
await xo.loadContinuation(comentario, modelo => modelo.querySelector('dia'), { merge: true });
```

El registro entrante debe tener el mismo nombre y namespace que el
padre. El modo parcial de `xo.xml.combine` actualiza los atributos
presentes, conserva el identificador interno de XOver y rechaza
identidades de registro incompatibles. Los hijos se agrupan por nombre
y namespace. Los que tienen `xml:id` o `id` se actualizan en su posición
y los nuevos se insertan en el marcador. Los hijos sin clave de un grupo
incluido se sustituyen juntos, en el orden del detalle y en la primera
posición que ocupaba el grupo. Así un nuevo `<payments>` actualiza la
colección de pagos. Los grupos omitidos, los atributos ausentes y los
demás marcadores se conservan. Para usarlo con un detalle ya cargado, llama
`xo.xml.combine(registro, detalle, { merge: true })`.

Las activaciones simultáneas del mismo comentario comparten la
petición. Ante un error, el marcador queda disponible para reintentar.
Una respuesta tardía descarta la inserción si la vista quitó el marcador
del modelo.

## Verificación

`tests/link-navigation.cjs` recorre enlaces internos, los botones Atrás
y Adelante y una respuesta demorada. Comprueba la vista activa, la
sección que sigue al store, el contenido permanente del destino y la
sección vinculada a una fuente fija.

En Edge pasaron las dos pruebas de navegación. En Chrome, la segunda
prueba devuelve HTTP 404 al solicitar el polyfill desde su servidor
simulado. Al servir `/polyfills/xslt.js` y
`/polyfills/xslt-polyfill/xslt-polyfill.min.js` en ese servidor,
ambas pruebas pasan con el polyfill activo.

| Plantilla probada en Chrome y Edge | Resultado al actualizar `title` |
| --- | --- |
| `<template><slot/></template>` | Agregar, modificar y quitar el atributo conservó el mismo botón, su listener y un atributo de estado local. Repetir la eliminación produjo cero diferencias. |
| `<template><div><slot/></div></template>` | El comparador detectó el cambio de atributo. Durante la combinación del DOM se reemplazó el botón y se perdió el listener registrado en la instancia anterior. |

## Indicadores para continuaciones

`xover.loadContinuation(marker, select, { merge: true, trackers })`
acepta una colección de indicadores. Los asocia a la petición lógica
y a la petición HTTP delegada, y los desasocia al terminar. El consumidor
puede usar a la vez un indicador junto al detalle y una notificación.

## Aviso de arranque

Para mostrar una vista antes de cargar el manifest, declara su fuente y el ID del destino en el HTML:

```html
<link rel="xover-startup" href="#preparing" target="preparing-view">
<template id="preparing"><p>Preparando la aplicación…</p></template>
<div id="preparing-view"></div>
```

Puedes declarar varios enlaces. XOver resuelve cada `href` mediante `xover.sources`. Se admiten claves registradas, nombres de templates con o sin `#` y rutas a recursos, por ejemplo `vistas/aviso.xhtml`. Sin `target`, el enlace solo carga la fuente.

Al recorrer los enlaces después de analizar el HTML, XOver espera cada enlace ordinario antes de continuar. Un enlace con `async` carga y aplica su vista en cuanto está lista, sin detener el manifest. Un enlace con `defer` inicia la carga al encontrarlo y aplica su vista después de los enlaces ordinarios, en orden de declaración y antes del manifest. Si tiene ambos atributos, prevalece `async`. La lista `start` del manifest sigue siendo secuencial.

Una fuente local como `#preparing` puede resolverse desde un template del HTML inicial. Las fuentes registradas tienen prioridad. El enlace compone el documento mediante `xover.dom.combine`; el contenido y el destino pertenecen al proyecto. Para renderizar una fuente después de cargar el manifest, usa la lista habitual `start`.

## Respuestas entre ventanas

`xover.network.broadcast` puede responder fuera de un evento del DOM.
La respuesta se publica en `rpc:json` y se retira tras enviarla. Si el
evento actual procede de un `StorageEvent`, XOver evita retransmitir la
respuesta a las otras ventanas para impedir un ciclo de mensajes.

Ejecuta `node tests/network-broadcast.cjs` para comprobar la limpieza de
la respuesta, el manejo de errores y la ausencia de ecos.
