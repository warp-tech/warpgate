// Browser wheel events -> wheel rotation for the web desktop viewer

// Rotation units in one notch of a classic wheel. Must match the server's
// `WHEEL_UNITS_PER_NOTCH`
const UNITS_PER_NOTCH = 120
// Pixels that one notch scrolls on a Windows target. Chrome on Windows reports the same
// number per notch. Other platforms differ, and macOS scales it with wheel speed
const PIXELS_PER_NOTCH = 100
// A notch scrolls three lines by default
const LINES_PER_NOTCH = 3

export interface WheelRotation {
    vertical: boolean
    // Positive is up or right
    rotation: number
}

// The delta of one notch, in the unit that `deltaMode` selects
function deltaPerNotch(e: WheelEvent): number {
    switch (e.deltaMode) {
        case WheelEvent.DOM_DELTA_LINE:
            return LINES_PER_NOTCH
        case WheelEvent.DOM_DELTA_PAGE:
            return PIXELS_PER_NOTCH / window.innerHeight
        default:
            return PIXELS_PER_NOTCH
    }
}

export class DesktopWheel {
    // The fraction of a unit that is not sent yet. A touchpad reports less than one unit
    // per event
    private pending = { x: 0, y: 0 }

    rotations(e: WheelEvent): WheelRotation[] {
        const perNotch = deltaPerNotch(e)
        return [
            // `deltaY` grows downwards
            { vertical: true, rotation: this.take('y', -e.deltaY, perNotch) },
            { vertical: false, rotation: this.take('x', e.deltaX, perNotch) },
        ].filter(r => r.rotation !== 0)
    }

    private take(axis: 'x' | 'y', delta: number, perNotch: number): number {
        // The multiplication comes first. Dividing first turns a whole notch into a
        // fraction and leaves a later notch one unit short
        const total = this.pending[axis] + (delta * UNITS_PER_NOTCH) / perNotch
        const whole = Math.trunc(total)
        this.pending[axis] = total - whole
        // The server drops a message whose rotation does not fit in 16 bits
        return Math.max(-0x8000, Math.min(0x7fff, whole))
    }
}
