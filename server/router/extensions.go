package router

import (
	"NanoKVM-Server/authn"
	"NanoKVM-Server/middleware"
	"NanoKVM-Server/service/extensions/netbird"
	"NanoKVM-Server/service/extensions/tailscale"

	"github.com/gin-gonic/gin"
)

func extensionsRouter(r *gin.Engine) {
	tailscaleRouter(r)
	netbirdRouter(r)
}

func tailscaleRouter(r *gin.Engine) {
	api := r.Group("/api/extensions/tailscale").Use(
		middleware.CheckToken(),
		middleware.RequirePermission(authn.PermTailscale),
	)

	ts := tailscale.NewService()

	api.POST("/install", ts.Install)     // install tailscale
	api.POST("/uninstall", ts.Uninstall) // uninstall tailscale
	api.GET("/status", ts.GetStatus)     // get tailscale status
	api.POST("/up", ts.Up)               // run tailscale up
	api.POST("/down", ts.Down)           // run tailscale down
	api.POST("/login", ts.Login)         // tailscale login
	api.POST("/logout", ts.Logout)       // tailscale logout
	api.POST("/start", ts.Start)         // tailscale start
	api.POST("/stop", ts.Stop)           // tailscale stop
	api.POST("/restart", ts.Restart)     // tailscale restart
}

func netbirdRouter(r *gin.Engine) {
	api := r.Group("/api/extensions/netbird").Use(
		middleware.CheckToken(),
		middleware.RequirePermission(authn.PermNetbird),
	)

	nb := netbird.NewService()

	api.POST("/install", nb.Install)     // install netbird from the configured url
	api.POST("/uninstall", nb.Uninstall) // uninstall netbird
	api.GET("/status", nb.GetStatus)     // get netbird status
	api.POST("/up", nb.Up)               // run netbird up
	api.POST("/down", nb.Down)           // run netbird down
	api.POST("/login", nb.Login)         // netbird login (setup key or sso)
	api.POST("/logout", nb.Logout)       // netbird deregister
	api.POST("/start", nb.Start)         // netbird start
	api.POST("/stop", nb.Stop)           // netbird stop
	api.POST("/restart", nb.Restart)     // netbird restart

	// An uploaded or downloaded binary runs as root, so upload and update also
	// require the update grant on top of netbird (each RequirePermission is one AND term).
	api.POST("/upload", middleware.RequirePermission(authn.PermUpdate), nb.Upload)
	api.GET("/update", nb.CheckUpdate)
	api.POST("/update", middleware.RequirePermission(authn.PermUpdate), nb.Update)
	api.GET("/options", nb.GetOptions)
	api.POST("/options", nb.SetOptions)
}
