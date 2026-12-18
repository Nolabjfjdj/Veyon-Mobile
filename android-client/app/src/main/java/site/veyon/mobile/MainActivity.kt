package site.veyon.mobile

import android.app.Activity
import android.os.Bundle
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val message = TextView(this).apply {
            text = "Veyon Mobile\n\nAndroid client foundation"
            textSize = 20f
            setPadding(32, 48, 32, 32)
        }
        setContentView(message)
    }
}
