import { fromAction } from 'svelte/attachments'
import { link as linkAction } from 'svelte-spa-router'

/** `svelte-spa-router`'s `link` action as an attachment: `<a href="/x" {@attach link}>` */
export const link = fromAction(linkAction, () => undefined)
