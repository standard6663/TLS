
export function get_process_architecture() : string{
        return Process.arch;
}


export function isMacOS(): boolean{
    if(get_process_architecture() === "x64" && Process.platform == "darwin"){
        return true
    }else{
        return false
    }
}


export function isLinux(): boolean {
    if (Process.platform == "linux") {

        if (Java.available == false && Process.platform == "linux") {
            return true
        } else {
            try {
                Java.androidVersion 
                return false
            } catch (error) {
                return true
            }

        }
    }else{
        return false
    }
}

