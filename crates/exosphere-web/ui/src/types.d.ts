// Shapes of what the server sends. Declarations only: nothing is compiled from this.
interface Server { id: string; name: string; kind: string; permissions: string[]; description?: string }
interface Me { username: string; is_admin: boolean; csrf: string; network_name?: string | null; [more: string]: any }
