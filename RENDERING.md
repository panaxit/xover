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
