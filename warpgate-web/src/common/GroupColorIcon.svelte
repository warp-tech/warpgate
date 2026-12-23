<script lang="ts">
    import { faCircle as faCircleOutline } from '@fortawesome/free-regular-svg-icons'
    import { faChevronRight, faCircle } from '@fortawesome/free-solid-svg-icons'
    import type { BootstrapThemeColor } from 'gateway/lib/api'
    import Fa from 'svelte-fa'

    const {
        color,
        collapsed = false,
    }: {
        color: BootstrapThemeColor | ''
        collapsed?: boolean
    } = $props()

    // From the theme, so a group reads the same in light and dark.
    const COLORS: Record<string, string> = {
        primary: 'var(--wg-primary)',
        secondary: 'var(--wg-outline)',
        success: 'var(--wg-tertiary)',
        danger: 'var(--wg-error)',
        warning: 'var(--wg-secondary)',
        info: 'var(--wg-info)',
        light: 'var(--wg-outline-variant)',
        dark: 'var(--wg-text)',
    }
</script>

<Fa
    fw
    icon={collapsed ? faChevronRight : color ? faCircle : faCircleOutline}
    color={COLORS[color.toLowerCase()] ?? 'var(--wg-text-muted)'}
/>
